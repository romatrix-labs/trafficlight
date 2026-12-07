# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""location matching precedence.

Reference: https://nginx.org/en/docs/http/ngx_http_core_module.html#location
= exact  >  ^~ prefix (suppresses regex)  >  regex (first match)  >  longest prefix
"""

from conftest import route

CONF = """
http {
  server {
    listen 80;
    location = /exact { return 200 "exact"; }
    location ^~ /images/ { return 200 "caret"; }
    location ~ \\.php$ { return 200 "php"; }
    location ~ ^/first/ { return 200 "first-regex"; }
    location ~ ^/first/sub { return 200 "second-regex"; }
    location /docs/ { return 200 "docs"; }
    location / { return 200 "root"; }
  }
}
"""


def body(path):
    return route(CONF, f"GET {path}").outcome.body


def test_exact_match_short_circuits():
    assert body("/exact") == "exact"


def test_exact_requires_full_equality():
    # /exact/more is not an exact match; falls to longest prefix (root).
    assert body("/exact/more") == "root"


def test_caret_prefix_suppresses_regex():
    # /images/pic.php would match ~ \.php$, but ^~ /images/ wins and blocks regex.
    assert body("/images/pic.php") == "caret"


def test_regex_beats_plain_prefix():
    # /docs/x.php: plain prefix /docs/ vs regex \.php$ -> regex wins.
    assert body("/docs/readme.php") == "php"


def test_plain_prefix_when_no_regex_matches():
    assert body("/docs/readme.txt") == "docs"


def test_longest_prefix_selected():
    conf = """
    http { server { listen 80;
      location /a/ { return 200 "short"; }
      location /a/b/ { return 200 "long"; }
    } }
    """
    assert route(conf, "GET /a/b/c").outcome.body == "long"


def test_regex_first_match_wins_in_order():
    # /first/sub matches both regexes; the earlier one wins.
    assert body("/first/sub") == "first-regex"


def test_root_catch_all():
    assert body("/anything/else") == "root"
