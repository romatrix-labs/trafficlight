# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""`error_page` and named locations.

Every expectation here was ground-truthed against nginx 1.28.3 before it was
implemented. The subtle one, and the reason this directive went unmodelled for
so long: **without `=` the original status is preserved and only the body
changes**, so a differential comparison that looks at status alone reports
perfect agreement while nginx serves entirely different content.
"""

from __future__ import annotations

import pytest

CONF = """
http {
    upstream app { server 10.0.0.1:80; }
    server {
        listen 80 default_server;
        server_name t.example;
        error_page 404 /fallback;
        error_page 403 = @named;
        error_page 500 =200 /fixed;
        location /fallback { return 200 "FROM-ERROR-PAGE"; }
        location /fixed    { return 503 "FROM-FIXED"; }
        location @named    { return 200 "FROM-NAMED"; }
        location /gone     { return 404; }
        location /denied   { return 403; }
        location /boom     { return 500; }
        location /         { return 204; }
    }
}
"""


def test_error_page_preserves_the_original_status(route_fn):
    """nginx 1.28.3: GET /gone -> 404, body FROM-ERROR-PAGE."""
    out = route_fn(CONF, "GET /gone -H Host:t.example").outcome
    assert out.status == 404                 # not 200 from the handler
    assert out.body == "FROM-ERROR-PAGE"     # but the handler's content


def test_bare_equals_takes_the_handler_status(route_fn):
    """nginx 1.28.3: GET /denied -> 200, body FROM-NAMED."""
    out = route_fn(CONF, "GET /denied -H Host:t.example").outcome
    assert out.status == 200
    assert out.body == "FROM-NAMED"


def test_equals_code_forces_that_status(route_fn):
    """`error_page 500 =200 /fixed` wins over the handler's own 503."""
    out = route_fn(CONF, "GET /boom -H Host:t.example").outcome
    assert out.status == 200
    assert out.body == "FROM-FIXED"


def test_a_request_that_does_not_error_is_untouched(route_fn):
    out = route_fn(CONF, "GET /anything -H Host:t.example").outcome
    assert out.status == 204 and not out.body


def test_the_error_page_target_is_reachable_directly(route_fn):
    out = route_fn(CONF, "GET /fallback -H Host:t.example").outcome
    assert out.status == 200 and out.body == "FROM-ERROR-PAGE"


# ---- named locations -------------------------------------------------------

def test_a_named_location_never_matches_a_uri(route_fn):
    """`location @named` is reachable only by internal redirect. A request for
    the literal path must fall through to the catch-all."""
    out = route_fn(CONF, "GET /@named -H Host:t.example").outcome
    assert out.status == 204                 # the `location /` catch-all
    assert out.body != "FROM-NAMED"


def test_a_named_location_does_not_shadow_a_prefix(route_fn):
    conf = """
    http { server { listen 80; server_name t;
      location @a { return 200 "named"; }
      location /a { return 201 "prefix"; }
    } }
    """
    assert route_fn(conf, "GET /a -H Host:t").outcome.status == 201


def test_an_unknown_named_target_does_not_crash(route_fn):
    conf = """
    http { server { listen 80; server_name t;
      error_page 404 = @missing;
      location / { return 404; }
    } }
    """
    out = route_fn(conf, "GET /x -H Host:t").outcome
    assert out is not None                    # degrades, does not raise


# ---- loop safety -----------------------------------------------------------

def test_a_self_referential_error_page_terminates(route_fn):
    """`error_page 404 /loop` where /loop itself 404s. nginx aborts the chain;
    so must we, rather than recursing forever."""
    conf = """
    http { server { listen 80; server_name t;
      error_page 404 /loop;
      location /loop { return 404; }
      location / { return 404; }
    } }
    """
    trace = route_fn(conf, "GET /x -H Host:t")
    assert trace.outcome is not None
    assert any("cycle" in s.detail for s in trace.steps if s.phase == "error-page")


# ---- bodyless statuses -----------------------------------------------------

@pytest.mark.parametrize("status", [204, 304, 100])
def test_a_bodyless_status_drops_the_text(route_fn, status):
    """RFC 9110: 1xx, 204 and 304 carry no body, and nginx drops the argument.
    Found by the differential harness once it started comparing bodies."""
    conf = f"""
    http {{ server {{ listen 80; server_name t;
      location / {{ return {status} "should-not-be-sent"; }}
    }} }}
    """
    out = route_fn(conf, "GET /x -H Host:t").outcome
    assert out.status == status and not out.body


def test_a_normal_status_keeps_its_body(route_fn):
    conf = 'http { server { listen 80; server_name t; location / { return 200 "kept"; } } }'
    assert route_fn(conf, "GET /x -H Host:t").outcome.body == "kept"
