# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""`internal` locations and `limit_except`, as nginx 1.28.3 resolves them.

Each rule was measured against nginx before it was written (the same config is
re-measured live in tests/test_integration_nginx.py), and follows the source:
an `internal` location answers an external request with 404 in
ngx_http_core_find_config_phase, before the trailing-slash redirect; a request
is internal once a rewrite changed its URI (ngx_http_script.c), after an
internal redirect (error_page, try_files, index) or after a jump to a named
location. For a method `limit_except` does not list, nginx swaps in the block's
own configuration as the location is chosen, so the location's own rewrite
phase -- `return` included -- never runs.
"""

import pytest

from conftest import route

CONF = """
http { server { listen 80; server_name t;
  location ^~ /priv/ { internal; return 200 "priv"; }
  location /via-rewrite { rewrite ^ /priv/x last; }
  location /via-flagless { rewrite ^ /priv/y; }
  location /via-errpage { error_page 404 = /priv/e; return 404; }
  location @named { rewrite ^ /priv/n last; }
  location /via-named { error_page 418 = @named; return 418; }
  location /dir/ { internal; proxy_pass http://up; }
  location /le { limit_except GET { deny all; } return 200 "le-return"; }
  location /le2 { limit_except GET { deny all; } proxy_pass http://up; }
  location /le4 { limit_except GET { allow 10.0.0.0/8; deny all; } proxy_pass http://up; }
  location / { return 200 "root"; }
} }
"""


def out(spec):
    return route(CONF, spec).outcome


def test_an_external_request_to_an_internal_location_is_404():
    assert out("GET /priv/a").status == 404


@pytest.mark.parametrize("path", ["/via-rewrite", "/via-flagless", "/via-errpage",
                                  "/via-named"])
def test_an_internal_redirect_may_enter_it(path):
    o = out(f"GET {path}")
    assert o.status == 200 and "priv" in o.summary


def test_the_404_comes_before_the_trailing_slash_redirect():
    assert out("GET /dir").status == 404


def test_limit_except_lets_listed_methods_through_and_get_implies_head():
    assert out("GET /le2").kind == "proxy"
    assert out("HEAD /le2").kind == "proxy"


def test_limit_except_refuses_other_methods_before_the_location_returns():
    assert out("POST /le").status == 403
    assert out("DELETE /le2").status == 403
    assert out("GET /le").status == 200


def test_address_rules_are_reported_not_guessed():
    assert out("POST /le4").kind == "unmodelled"
