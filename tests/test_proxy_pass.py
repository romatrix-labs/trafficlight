# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""proxy_pass URI rewriting -- the trailing-slash footgun.

Reference: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass
Canonical cases:
  location /name/ { proxy_pass http://up;  }  -> http://up/name/xyz   (URI unchanged)
  location /name/ { proxy_pass http://up/; }  -> http://up/xyz        (prefix stripped)
"""

import pytest

from conftest import route


def proxy(conf, path):
    return route(conf, f"GET {path}").outcome


def test_no_uri_forwards_full_request_uri():
    conf = """
    http { server { listen 80;
      location /api/ { proxy_pass http://backend; }
    } }
    """
    out = proxy(conf, "/api/users")
    assert out.kind == "proxy"
    assert out.target_uri == "/api/users"


def test_trailing_slash_strips_location_prefix():
    conf = """
    http { server { listen 80;
      location /api/ { proxy_pass http://backend/; }
    } }
    """
    assert proxy(conf, "/api/users").target_uri == "/users"


def test_proxy_pass_with_path_prefix_substitution():
    conf = """
    http { server { listen 80;
      location /name/ { proxy_pass http://127.0.0.1/remote/; }
    } }
    """
    # /name/xyz -> /remote/xyz  (nginx documented example)
    assert proxy(conf, "/name/xyz").target_uri == "/remote/xyz"


def test_query_string_is_preserved():
    conf = """
    http { server { listen 80;
      location /api/ { proxy_pass http://backend/; }
    } }
    """
    out = route(conf, "GET /api/users?active=1").outcome
    assert out.target_uri == "/users?active=1"


def test_upstream_name_is_resolved_to_servers():
    conf = """
    http {
      upstream pool { server 10.0.0.1:8080; server 10.0.0.2:8080; }
      server { listen 80; location / { proxy_pass http://pool; } }
    }
    """
    out = proxy(conf, "/x")
    assert out.upstream == "pool"
    assert "10.0.0.1:8080" in out.resolved_servers
    assert "10.0.0.2:8080" in out.resolved_servers


def test_variable_in_proxy_pass_disables_substitution():
    conf = """
    http {
      map $host $backend { default up1.internal; api.example.com up2.internal; }
      server { listen 80;
        location /api/ { proxy_pass http://$backend; }
      }
    }
    """
    out = route(conf, 'GET /api/users -H "Host: api.example.com"').outcome
    assert out.upstream == "up2.internal"
    # No URI in proxy_pass value -> full request URI forwarded.
    assert out.target_uri == "/api/users"


# ---- leading slashes in the raw-forwarding regime --------------------------
#
# Found on 8 September 2026 by firing `trafficlight diff`'s own request corpus
# at real nginx: the equivalence corpus probes `//probe` against `location /`,
# a combination the differential harness's own generator never produced, so
# 20,604 passing comparable requests had not covered it.

_RAW = """
http {
    upstream up { server 10.0.0.1:80; }
    server {
        listen 80;
        server_name probe.test;
        location /keep/ { proxy_pass http://up; }
        location /      { proxy_pass http://up; }
    }
}
"""


@pytest.mark.parametrize("sent,forwarded", [
    ("//a//b", "/a//b"),        # leading run collapsed, interior kept
    ("///a//b", "/a//b"),
    ("//a", "/a"),
    ("//", "/"),
    ("///", "/"),
    ("/a//b", "/a//b"),         # nothing leading to collapse
    ("//a/./b", "/a/./b"),      # not the normalized URI: /./ survives
    ("//a/../b", "/a/../b"),
    ("//%2Fa", "/%2Fa"),        # no percent-decoding either
    ("/keep//probe", "/keep//probe"),
])
def test_no_uri_proxy_pass_collapses_only_the_leading_slash_run(sent, forwarded):
    """nginx measured directly at 1.28.3: a no-URI `proxy_pass` forwards the raw
    URI with its *leading* slash run collapsed to one, and nothing else changed.

    The `/./` and `%2F` cases are what prove it is not a fallback to the
    normalized URI -- normalization would have produced `/a/b` and `//a`.
    """
    trace = route(_RAW, f'GET {sent} -H "Host: probe.test"')
    assert trace.outcome.kind == "proxy"
    assert trace.outcome.target_uri == forwarded


def test_request_uri_keeps_the_leading_slashes():
    """`$request_uri` is a different field and is *not* collapsed. Applying the
    rule to both was the tempting wrong fix; nginx settled it."""
    conf = """
    http { server { listen 80; server_name probe.test;
        location / { return 200 $request_uri; }
    } }
    """
    trace = route(conf, 'GET //a//b -H "Host: probe.test"')
    assert trace.outcome.body == "//a//b"
