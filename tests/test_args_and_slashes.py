# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Query arguments across rewrite, and `merge_slashes off`.

Both were wrong before and both were invisible to the harness, which compared
`return` bodies as substrings (`uri=/` "matched" an observed `uri=//`).
Every expectation was measured against nginx 1.28.3.
"""

import pytest

from conftest import route

REWRITE = """
http { server { listen 80;
  location /n { rewrite ^/n/(.*)$ /out/$1?q=2 last; }
  location /x { rewrite ^ /out/x? last; }
  location /y { rewrite ^ /out/y?k=1? last; }
  location /z { rewrite ^ /out/z?k=1 redirect; }
  location /out { return 200 "args=$args uri=$uri"; }
} }"""


@pytest.mark.parametrize("request_line, body", [
    ("GET /n/k?orig=1", "args=q=2&orig=1 uri=/out/k"),   # appended, with &
    ("GET /n/k", "args=q=2 uri=/out/k"),
    ("GET /x?o=1", "args= uri=/out/x"),                  # trailing ? drops them
    ("GET /y?o=1", "args=k=1 uri=/out/y"),               # ...even after new ones
])
def test_rewrite_keeps_or_drops_arguments_like_nginx(request_line, body):
    assert route(REWRITE, request_line).outcome.body == body


def test_relative_redirect_appends_arguments_too():
    out = route(REWRITE, "GET /z?o=1").outcome
    assert out.status == 302 and out.location_header.endswith("/out/z?k=1&o=1")


SLASHES = """
http { server { listen 80; merge_slashes off;
  location / { return 200 "uri=$uri"; }
  location /a/b { return 200 "ab=$uri"; }
} }"""


@pytest.mark.parametrize("path, body", [
    ("//a//b", "uri=//a//b"),
    ("/a//b", "uri=/a//b"),          # no longer reaches /a/b
    ("/a/b", "ab=/a/b"),
    ("/a//../b", "ab=/a/b"),         # dot segments still resolve
    ("/a//./b", "uri=/a//b"),
    ("//", "uri=//"),
    ("/a//", "uri=/a//"),
    ("/a/..//b", "uri=//b"),
    ("/a/b//..", "ab=/a/b/"),
])
def test_merge_slashes_off(path, body):
    assert route(SLASHES, f"GET {path}").outcome.body == body


def test_merge_slashes_is_on_by_default_and_inherits_from_http():
    on = SLASHES.replace(" merge_slashes off;", "")
    assert route(on, "GET /a//b").outcome.body == "ab=/a/b"
    at_http = SLASHES.replace("server { listen 80; merge_slashes off;",
                              "merge_slashes off; server { listen 80;")
    assert route(at_http, "GET /a//b").outcome.body == "uri=/a//b"
