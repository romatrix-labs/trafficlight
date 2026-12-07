# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""proxy_pass URI edge cases and auto_redirect/regex interaction.

Every assertion here was ground-truthed against nginx 1.28 by the config
fuzzer (`routesim.diff.fuzz`) -- these are the exact cases where hand-reasoning
about the trailing-slash footgun goes wrong.
"""

from conftest import route


def target(conf, path, host="h"):
    out = route(conf, f"GET {path} -H Host:{host}").outcome
    return (out.kind, getattr(out, "target_uri", None), getattr(out, "status", None),
            getattr(out, "location_header", None))


def _proxy(loc, pp, req, rw=""):
    conf = f"http {{ server {{ listen 80; server_name h; location {loc} {{ {rw} proxy_pass {pp}; }} }} }}"
    return route(conf, f"GET {req} -H Host:h").outcome


# ---- the proxy_pass URI matrix (see probe against nginx) -------------------

def test_root_proxy_uri_merges_junction_slash():
    # `/img` + `proxy_pass http://e/;` on `/img/x` -> `/x` (NOT `//x`)
    assert _proxy("/img", "http://e/", "/img/x").target_uri == "/x"
    assert _proxy("/img/", "http://e/", "/img/x").target_uri == "/x"


def test_nonroot_proxy_uri_plain_concat_keeps_double_slash():
    # `/v1` + `proxy_pass http://e/api/;` on `/v1/x` -> `/api//x` (plain concat)
    assert _proxy("/v1", "http://e/api/", "/v1/x").target_uri == "/api//x"


def test_proxy_uri_prefix_substitution():
    assert _proxy("/name/", "http://e/remote/", "/name/page").target_uri == "/remote/page"
    assert _proxy("/img", "http://e/pre", "/img/x").target_uri == "/pre/x"


def test_no_uri_proxy_forwards_raw():
    assert _proxy("/img/", "http://e", "/img/x").target_uri == "/img/x"


# ---- rewrite interaction ---------------------------------------------------

def test_break_rewrite_forwards_full_rewritten_uri():
    # A rewrite in the *same* location as proxy_pass -> full rewritten URI,
    # ignoring the proxy_pass URI.
    for pp in ("http://e/", "http://e/pre/", "http://e"):
        out = _proxy("/a/", pp, "/a/x", "rewrite ^/a/(.*)$ /docs/$1 break;")
        assert out.target_uri == "/docs/x", pp


def test_last_rewrite_uses_new_location_substitution():
    # `last` re-matches a *new* location, whose proxy_pass does normal
    # substitution (the rewrite flag does not stay sticky).
    conf = """
    http { server { listen 80; server_name h;
      location /blog/media/ { rewrite ^/blog/media/(.*)$ /users/$1 last; proxy_pass http://a; }
      location /users { proxy_pass http://b/; }
    } }
    """
    out = route(conf, "GET /blog/media/ -H Host:h").outcome
    assert out.kind == "proxy"
    assert out.target_uri == "/"          # /users/ -> strip /users -> "/" via root proxy_uri


# ---- auto_redirect precedence ---------------------------------------------

def test_auto_redirect_suppresses_regex():
    # A proxied `/assets/auth/` auto_redirects `/assets/auth` even though a
    # regex `^/assets/` would also match -- nginx decides it before regex.
    conf = """
    http { server { listen 80; server_name h;
      location /assets/auth/ { proxy_pass http://a/cart/; }
      location ~ ^/assets/ { proxy_pass http://a; }
    } }
    """
    out = route(conf, "GET /assets/auth -H Host:h").outcome
    assert out.kind == "redirect" and out.status == 301
    assert out.location_header == "http://h/assets/auth/"


def test_direct_location_beats_auto_redirect():
    # A real `location /v1` wins over auto_redirecting to `location /v1/`.
    conf = """
    http { server { listen 80; server_name h;
      location /v1/ { proxy_pass http://a/shop/; }
      location /v1  { proxy_pass http://a/assets/; }
    } }
    """
    out = route(conf, "GET /v1 -H Host:h").outcome
    assert out.kind == "proxy"           # not a redirect
    # /v1 matches location /v1 exactly; remainder "" -> proxy_uri "/assets/"
    assert out.target_uri == "/assets/"


def test_root_proxy_uri_collapses_a_rewrite_produced_double_slash():
    """`rewrite` runs *after* URI normalization and can reintroduce doubled
    slashes; nginx does not re-normalize. When the proxy URI is `/`, the
    junction still collapses every leading slash of the remainder.

    Ground-truthed against nginx 1.28.3 -- found by `routesim fuzz` on a
    held-out seed, where routesim forwarded `//probe` and nginx sent `/probe`.
    """
    conf = """
    http { server { listen 80; server_name h;
      location /a  { rewrite ^/a(.*)$ /x/$1 last; }
      location ^~ /x { proxy_pass http://up/; }
    } }
    """
    out = route(conf, "GET /a/probe -H Host:h").outcome
    assert out.kind == "proxy"
    assert out.target_uri == "/probe"        # not "//probe"


def test_root_proxy_uri_collapses_however_many_slashes():
    conf = """
    http { server { listen 80; server_name h;
      location /a  { rewrite ^/a(.*)$ /x//$1 last; }
      location ^~ /x { proxy_pass http://up/; }
    } }
    """
    assert route(conf, "GET /a/probe -H Host:h").outcome.target_uri == "/probe"


def test_a_non_root_proxy_uri_still_concatenates_verbatim():
    """The collapse is specific to proxy_uri == "/". A named prefix keeps
    nginx's plain-concatenation behaviour: `/pre/` + `//probe` reaches the
    backend as `/pre///probe`, three slashes and all. Verified against
    nginx 1.28.3 -- this looks like a bug and is not one."""
    conf = """
    http { server { listen 80; server_name h;
      location /a  { rewrite ^/a(.*)$ /x/$1 last; }
      location ^~ /x { proxy_pass http://up/pre/; }
    } }
    """
    assert route(conf, "GET /a/probe -H Host:h").outcome.target_uri == "/pre///probe"


def test_no_uri_proxy_pass_forwards_the_rewritten_uri_verbatim():
    """The complementary case, which pins that nginx does not normalize after a
    rewrite: with no URI on proxy_pass the doubled slash survives to the
    backend."""
    conf = """
    http { server { listen 80; server_name h;
      location /b  { rewrite ^/b(.*)$ /y/$1 last; }
      location ^~ /y { proxy_pass http://up; }
    } }
    """
    assert route(conf, "GET /b/probe -H Host:h").outcome.target_uri == "/y//probe"
