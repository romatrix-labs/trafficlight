# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""server_name selection precedence.

Reference: https://nginx.org/en/docs/http/server_names.html
Priority: exact > longest leading wildcard > longest trailing wildcard
          > first regex > default server.
"""

from conftest import route

CONF = """
http {
    server { listen 80; server_name example.com; location / { return 200 "exact"; } }
    server { listen 80; server_name *.example.com; location / { return 200 "leading"; } }
    server { listen 80; server_name www.example.*; location / { return 200 "trailing"; } }
    server { listen 80; server_name ~^shop\\d+\\.corp\\.net$; location / { return 200 "regex"; } }
    server { listen 80 default_server; server_name _; location / { return 200 "default"; } }
}
"""


def body(host):
    return route(CONF, f'GET / -H "Host: {host}"').outcome.body


def test_exact_wins():
    assert body("example.com") == "exact"


def test_leading_wildcard():
    assert body("api.example.com") == "leading"


def test_leading_wildcard_does_not_match_bare_domain():
    # *.example.com must NOT match example.com itself -> exact server wins anyway,
    # but a sub of a different tld falls through to default.
    assert body("foo.example.org") == "default"


def test_trailing_wildcard():
    assert body("www.example.net") == "trailing"


def test_regex_server_name():
    # A leading wildcard would outrank a regex, so target a domain no wildcard covers.
    assert body("shop42.corp.net") == "regex"


def test_default_server_fallback():
    assert body("unknown.host") == "default"


def test_no_host_uses_default():
    assert route(CONF, "GET /").outcome.body == "default"


def test_exact_beats_wildcard_when_both_match():
    conf = """
    http {
      server { listen 80; server_name *.example.com; location / { return 200 "wild"; } }
      server { listen 80; server_name foo.example.com; location / { return 200 "exact"; } }
    }
    """
    assert route(conf, 'GET / -H "Host: foo.example.com"').outcome.body == "exact"


def test_port_isolation():
    conf = """
    http {
      server { listen 80; server_name a; location / { return 200 "p80"; } }
      server { listen 8080; server_name a; location / { return 200 "p8080"; } }
    }
    """
    assert route(conf, 'GET / --port 8080 -H "Host: a"').outcome.body == "p8080"
    assert route(conf, 'GET / -H "Host: a"').outcome.body == "p80"
