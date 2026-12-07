# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""map blocks and basic if conditions."""

from conftest import route


def test_map_default_and_match():
    conf = """
    http {
      map $http_host $pool {
        default        pool-default;
        api.example.com pool-api;
        ~^shop         pool-shop;
      }
      server { listen 80; location / { proxy_pass http://$pool; } }
    }
    """
    assert route(conf, 'GET / -H "Host: api.example.com"').outcome.upstream == "pool-api"
    assert route(conf, 'GET / -H "Host: shop1.example.com"').outcome.upstream == "pool-shop"
    assert route(conf, 'GET / -H "Host: other.com"').outcome.upstream == "pool-default"


def test_if_equals_return():
    conf = """
    http { server { listen 80;
      location / {
        if ($request_method = POST) { return 405; }
        return 200 "ok";
      }
    } }
    """
    assert route(conf, "POST /").outcome.status == 405
    assert route(conf, "GET /").outcome.status == 200


def test_if_regex_sets_captures():
    conf = """
    http { server { listen 80;
      location / {
        if ($http_user_agent ~* (msie|trident)) { return 200 "old-ie"; }
        return 200 "modern";
      }
    } }
    """
    assert route(conf, 'GET / -H "User-Agent: MSIE 9.0"').outcome.body == "old-ie"
    assert route(conf, 'GET / -H "User-Agent: Firefox"').outcome.body == "modern"


def test_if_filesystem_test_is_unknown_and_skipped():
    conf = """
    http { server { listen 80;
      location / {
        if (!-f $request_filename) { return 200 "would-fallback"; }
        return 200 "file-exists-path";
      }
    } }
    """
    # We can't check the filesystem, so the branch is skipped and a warning noted.
    trace = route(conf, "GET /x")
    assert trace.outcome.body == "file-exists-path"
    assert any("not simulated" in w for w in trace.warnings)
