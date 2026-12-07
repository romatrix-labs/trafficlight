# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""URI normalization + auto_redirect.

These pin behavior ground-truthed against nginx 1.28 via the differential
harness: nginx percent-decodes, merges slashes, and resolves dot-segments
*before* matching a location, 400s on traversal above root, and 301s the
slashless form of a proxied prefix location.
"""

from conftest import route

from routesim.engine.uri import normalize, percent_decode


# ---- the normalize() primitive --------------------------------------------

def test_percent_decode_basic():
    assert percent_decode("/x%2Ephp") == "/x.php"
    assert percent_decode("/adm%69n") == "/admin"
    assert percent_decode("/a%2Fb") == "/a/b"


def test_percent_decode_rejects_malformed_and_nul():
    assert percent_decode("/x%2") is None
    assert percent_decode("/x%zz") is None
    assert percent_decode("/x%00") is None


def test_normalize_dot_segments_and_slashes():
    assert normalize("/a/./b")[0] == "/a/b"
    assert normalize("/a//b")[0] == "/a/b"
    assert normalize("/a/x/../b")[0] == "/a/b"
    assert normalize("/api/../admin/")[0] == "/admin/"
    assert normalize("//admin/")[0] == "/admin/"


def test_normalize_preserves_trailing_slash():
    assert normalize("/admin/../api/")[0] == "/api/"
    assert normalize("/a/b/..")[0] == "/a/"


def test_normalize_rejects_traversal_above_root():
    assert normalize("/../etc")[0] is None
    assert normalize("/a/../../x")[0] is None


# ---- normalization as it affects routing ----------------------------------

CONF = """
http {
  upstream api { server 10.0.0.1:80; }
  server {
    listen 80;
    server_name h;
    location = /x.php  { return 210; }
    location /admin/   { return 211; }
    location ~ \\.php$  { return 212; }
    location /api/     { proxy_pass http://api/; }
    location /         { return 404; }
  }
}
"""


def status(path):
    return route(CONF, f"GET {path} -H Host:h").outcome.status


def test_traversal_reaches_admin():
    assert route(CONF, "GET /api/../admin/ -H Host:h").outcome.status == 211


def test_encoded_dot_hits_php_exact():
    assert status("/x%2Ephp") == 210


def test_double_leading_slash_matches_admin():
    assert status("//admin/") == 211


def test_encoded_traversal_into_admin():
    assert route(CONF, "GET /api/..%2Fadmin/ -H Host:h").outcome.status == 211


def test_case_sensitive_no_match():
    # /API/ must NOT match /api/ -> falls to catch-all 404
    assert status("/API/") == 404


def test_traversal_above_root_is_400():
    assert status("/../etc") == 400


def test_normalized_proxy_uri_strips_prefix():
    out = route(CONF, "GET /api/./users -H Host:h").outcome
    assert out.kind == "proxy" and out.target_uri == "/users"


# ---- auto_redirect ---------------------------------------------------------

def test_auto_redirect_on_proxied_prefix():
    out = route(CONF, "GET /api -H Host:h").outcome
    assert out.kind == "redirect" and out.status == 301
    assert out.location_header == "http://h/api/"


def test_no_auto_redirect_for_return_location():
    # /admin (return location, not proxied) must NOT 301 -> catch-all 404.
    assert status("/admin") == 404


def test_auto_redirect_preserves_query():
    out = route(CONF, "GET /api?a=1 -H Host:h").outcome
    assert out.location_header == "http://h/api/?a=1"


# ---- $request_uri vs $uri, and no-URI proxy forwarding ---------------------

def test_request_uri_stays_original_while_uri_normalized():
    conf = """
    http { server { listen 80; server_name h;
      location / { return 200 "uri=$uri rq=$request_uri"; }
    } }
    """
    out = route(conf, "GET /a/../b?x=1 -H Host:h").outcome
    assert out.body == "uri=/b rq=/a/../b?x=1"


def test_no_uri_proxy_forwards_raw_original():
    conf = """
    http { server { listen 80; server_name h;
      location /raw/ { proxy_pass http://up; }
    } }
    """
    out = route(conf, "GET /raw/a/../b -H Host:h").outcome
    assert out.target_uri == "/raw/a/../b"   # raw, un-normalized


def test_rewrite_break_forwards_rewritten_uri_for_no_uri_proxy():
    conf = """
    http { server { listen 80; server_name h;
      location /old/ { rewrite ^/old/(.*)$ /new/$1 break; proxy_pass http://up; }
    } }
    """
    assert route(conf, "GET /old/thing -H Host:h").outcome.target_uri == "/new/thing"
