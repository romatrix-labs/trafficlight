# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""rewrite / return / try_files semantics.

Reference: https://nginx.org/en/docs/http/ngx_http_rewrite_module.html
"""

import pytest

from conftest import route


def test_return_status_and_body():
    conf = 'http { server { listen 80; location / { return 418 "teapot"; } } }'
    out = route(conf, "GET /").outcome
    assert out.status == 418 and out.body == "teapot"


def test_return_redirect_with_url():
    conf = 'http { server { listen 80; location / { return 301 https://new.example.com$request_uri; } } }'
    out = route(conf, "GET /path?x=1").outcome
    assert out.kind == "redirect" and out.status == 301
    assert out.location_header == "https://new.example.com/path?x=1"


def test_rewrite_break_stays_in_location():
    conf = """
    http { server { listen 80;
      location /old/ {
        rewrite ^/old/(.*)$ /new/$1 break;
        proxy_pass http://backend;
      }
    } }
    """
    out = route(conf, "GET /old/thing").outcome
    # break -> URI rewritten, same location's proxy_pass runs on the new URI.
    assert out.kind == "proxy"
    assert out.target_uri == "/new/thing"


def test_rewrite_last_restarts_location_search():
    conf = """
    http { server { listen 80;
      location /old/ { rewrite ^/old/(.*)$ /new/$1 last; }
      location /new/ { return 200 "landed-in-new"; }
    } }
    """
    assert route(conf, "GET /old/thing").outcome.body == "landed-in-new"


def test_rewrite_redirect_flag_emits_302():
    conf = """
    http { server { listen 80;
      location / { rewrite ^/foo$ /bar redirect; }
    } }
    """
    out = route(conf, "GET /foo").outcome
    assert out.kind == "redirect" and out.status == 302
    assert out.location_header == "/bar"


def test_rewrite_permanent_flag_emits_301():
    conf = 'http { server { listen 80; location / { rewrite ^/foo$ /bar permanent; } } }'
    out = route(conf, "GET /foo").outcome
    assert out.kind == "redirect" and out.status == 301


def test_rewrite_cycle_limit_is_500():
    conf = """
    http { server { listen 80;
      location / { rewrite ^/(.*)$ /$1 last; }
    } }
    """
    # /x rewrites to /x endlessly -> nginx returns 500 after 10 cycles.
    out = route(conf, "GET /loop").outcome
    assert out.status == 500


def test_try_files_reports_fallback_uri():
    conf = 'http { server { listen 80; location / { try_files $uri $uri/ /index.html; } } }'
    out = route(conf, "GET /spa/route").outcome
    assert out.kind == "try_files"
    assert out.fallback_uri == "/index.html"
    assert "/spa/route" in out.candidates


def test_try_files_reports_fallback_code():
    conf = 'http { server { listen 80; location / { try_files $uri =404; } } }'
    out = route(conf, "GET /missing").outcome
    assert out.fallback_code == 404


def test_server_level_return_short_circuits():
    conf = """
    http { server { listen 80;
      return 403;
      location / { return 200 "never"; }
    } }
    """
    assert route(conf, "GET /anything").outcome.status == 403


# ---- configuration string escapes ------------------------------------------
#
# Found on 8 September 2026 by the equivalence corpus against real nginx.
# crossplane returns the raw characters of a token, so `return 200 "ok\n"`
# arrived as a backslash and an `n` and was served that way -- nginx sends a
# newline. Escapes measured against nginx 1.28.3, not inferred.

@pytest.mark.parametrize("written,served", [
    (r'"ok\n"', "ok\n"),
    (r'"a\tb"', "a\tb"),
    (r'"a\rb"', "a\rb"),
    (r'"a\\b"', "a\\b"),
    (r'"a\xb"', "a\\xb"),      # unknown escape keeps its backslash
    (r'"a\0b"', "a\\0b"),
    (r'"plain"', "plain"),
])
def test_return_body_resolves_the_escapes_nginx_resolves(written, served):
    conf = """
    http { server { listen 80; server_name p.test;
        location = /b { return 200 %s; }
    } }
    """ % written
    trace = route(conf, 'GET /b -H "Host: p.test"')
    assert trace.outcome.body == served


# ---- the `$request_uri?` idiom ---------------------------------------------
#
# Found by the G3 harvest, 9 September 2026: a real config used
# `rewrite ^ https://$host$request_uri? permanent;` and routesim emitted the
# marker `?` literally. Measured against nginx 1.28.3.

_QMARK = """
http { server { listen 80; server_name p.test;
    location /q  { rewrite ^ https://$host$request_uri? permanent; }
    location /nq { rewrite ^ https://$host$request_uri permanent; }
} }
"""


@pytest.mark.parametrize("path,location", [
    ("/q", "https://p.test/q"),
    ("/q/deep", "https://p.test/q/deep"),
    # The marker suppresses the append; the query already inside $request_uri
    # is still there, so it survives exactly once.
    ("/q?a=1", "https://p.test/q?a=1"),
    ("/nq", "https://p.test/nq"),
    # Without the marker nginx appends $args on top of a replacement that
    # already ends in a query. This looks like a bug and is not one -- it is
    # why the `?` idiom exists.
    ("/nq?a=1", "https://p.test/nq?a=1?a=1"),
])
def test_trailing_question_mark_suppresses_the_query_append(path, location):
    trace = route(_QMARK, f'GET {path} -H "Host: p.test"')
    assert trace.outcome.kind == "redirect"
    assert trace.outcome.location_header == location


@pytest.mark.parametrize("path,location", [
    ("/a%2Eb", "https://p.test/a.b"),          # decoded
    ("/a%2Fb", "https://p.test/a/b"),          # decoded, delimiter and all
    ("/a%41b", "https://p.test/aAb"),
    ("/a%20b", "https://p.test/a%20b"),        # space is re-escaped
    ("/a//b", "https://p.test/a//b"),          # no slash merging
    ("/a/./b", "https://p.test/a/./b"),        # no dot-segment resolution
    ("/a%2e%2e/b", "https://p.test/a../b"),    # decoded, still not resolved
])
def test_redirect_location_is_decoded_then_re_escaped(path, location):
    """The URI in a rewrite-to-absolute-URL Location is neither `$request_uri`
    (raw: `%2E` intact) nor `$uri` (normalized: `//` merged). It is the decoded
    form with header-unsafe bytes put back -- measured against nginx 1.28.3."""
    conf = """
    http { server { listen 80; server_name p.test;
        location / { rewrite ^ https://$host$request_uri? permanent; }
    } }
    """
    trace = route(conf, f'GET {path} -H "Host: p.test"')
    assert trace.outcome.location_header == location


@pytest.mark.parametrize("flag", ["break", "last"])
def test_a_rewrite_to_an_empty_uri_is_a_500(flag):
    """`rewrite ^/api(.*)$ $1 break;` on exactly `/api` captures nothing, so the
    replacement expands to "". nginx refuses the request rather than forwarding
    an empty URI. Found in the G3 corpus, 9 September 2026; measured for both
    flags against nginx 1.28.3."""
    conf = """
    http { server { listen 80; server_name p.test;
        location /api { rewrite ^/api(.*)$ $1 %s; proxy_pass http://up; }
    } }
    """ % flag
    trace = route(conf, 'GET /api -H "Host: p.test"')
    assert trace.outcome.kind == "error"
    assert trace.outcome.status == 500


@pytest.mark.parametrize("path,forwarded", [
    ("/api/", "/"),
    ("/api/deep", "/deep"),
    ("/apix", "x"),        # no leading slash; nginx forwards it as written
])
def test_a_non_empty_rewrite_capture_still_forwards(path, forwarded):
    conf = """
    http { server { listen 80; server_name p.test;
        location /api { rewrite ^/api(.*)$ $1 break; proxy_pass http://up; }
    } }
    """
    trace = route(conf, f'GET {path} -H "Host: p.test"')
    assert trace.outcome.kind == "proxy"
    assert trace.outcome.target_uri == forwarded
