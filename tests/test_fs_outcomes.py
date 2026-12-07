# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Filesystem-dependent outcomes: try_files, static files, directory indexes.

Each rule here was measured against real nginx on an empty fixture tree in
which only the declared `root` directories exist (engine/fs.py), before the
engine was taught it. `test_live_agreement_on_filesystem_outcomes` re-measures them when an nginx
is available (tests/test_integration_nginx.py).
"""

import pytest

from routesim.config import load_string
from routesim.engine import evaluate
from routesim.engine.fs import DEFAULT_ROOT, VirtualFS, resolve_root
from routesim.engine.request import parse_request

from conftest import route


def fs_route(conf: str, spec: str, fs: VirtualFS | None = None):
    config = load_string(conf)
    fs = fs if fs is not None else VirtualFS.for_config(config)
    return evaluate(config, parse_request(spec), fs=fs).outcome


SPA = """
http { server { listen 80; server_name t; root /srv/www;
  location /spa/ { try_files $uri $uri/ /index.html; }
  location = /index.html { proxy_pass http://app; }
  location /tf/ { try_files $uri /fb; }
  location /tfq/ { try_files $uri /fb?x=1&$args; }
  location /tfn/ { try_files $uri @app; }
  location /tf404/ { try_files $uri =404; }
  location = /fb { proxy_pass http://app; }
  location @app { proxy_pass http://app; }
  location / { }
} }
"""


# ---- the virtual filesystem -------------------------------------------------

def test_fs_holds_declared_roots_and_ancestors_only():
    fs = VirtualFS.for_config(load_string(SPA))
    assert fs.is_dir("/srv/www") and fs.is_dir("/srv") and fs.is_dir(DEFAULT_ROOT)
    assert not fs.is_dir("/srv/www/spa")
    assert not fs.is_file("/srv/www/index.html")


def test_relative_root_resolves_under_prefix():
    assert resolve_root("html") == "/__prefix__/html"
    assert resolve_root("/abs") == "/abs"


def test_without_fs_outcomes_are_unchanged():
    out = route(SPA, "GET /tf404/x").outcome
    assert out.kind == "try_files"


# ---- try_files ------------------------------------------------------------

def test_uri_fallback_drops_original_args():
    out = fs_route(SPA, "GET /tf/x?a=1")
    assert out.kind == "proxy" and out.target_uri == "/fb"


def test_uri_fallback_with_query_sets_args():
    out = fs_route(SPA, "GET /tfq/x?a=1")
    assert out.target_uri == "/fb?x=1&a=1"


def test_named_fallback_keeps_uri_and_args():
    out = fs_route(SPA, "GET /tfn/x?a=1")
    assert out.kind == "proxy" and out.target_uri == "/tfn/x?a=1"


def test_code_fallback():
    out = fs_route(SPA, "GET /tf404/x")
    assert out.kind == "return" and out.status == 404


def test_dir_test_is_decided_by_the_token_not_the_value():
    # `$uri/` on /spa/ tests a directory that does not exist -> fallback.
    out = fs_route(SPA, "GET /spa/route")
    assert out.kind == "proxy" and out.target_uri == "/index.html"
    # Once the directory exists, `$uri/` hits and the slashless URI gets 301.
    config = load_string(SPA)
    fs = VirtualFS.for_config(config)
    fs.add_dir("/srv/www/spa/route")
    out = evaluate(config, parse_request("GET /spa/route?q=1"), fs=fs).outcome
    assert out.kind == "redirect" and out.status == 301
    assert out.location_header.endswith("/spa/route/?q=1")


def test_file_hit_is_served_in_place():
    config = load_string(SPA)
    fs = VirtualFS.for_config(config)
    fs.add_file("/srv/www/tf/x")
    out = evaluate(config, parse_request("GET /tf/x"), fs=fs).outcome
    assert out.kind == "static" and out.resolved_path == "/srv/www/tf/x"


# ---- static serving and indexes -------------------------------------------

def test_existing_directory_without_index_is_403():
    out = fs_route(SPA, "GET /")
    assert out.kind == "return" and out.status == 403


def test_missing_directory_is_404():
    out = fs_route(SPA, "GET /nope/")
    assert out.status == 404


def test_missing_file_is_404():
    out = fs_route(SPA, "GET /x?y=1")
    assert out.status == 404


def test_index_file_is_an_internal_redirect():
    conf = """http { server { listen 80; root /srv/www;
      location = /index.html { return 200 "idx"; }
      location / { } } }"""
    config = load_string(conf)
    fs = VirtualFS.for_config(config)
    fs.add_file("/srv/www/index.html")
    out = evaluate(config, parse_request("GET /"), fs=fs).outcome
    assert out.status == 200 and out.body == "idx"


def test_try_files_cycle_is_500():
    conf = """http { server { listen 80; root /srv/www;
      location / { try_files $uri /index.html; } } }"""
    out = fs_route(conf, "GET /")
    assert out.status == 500


# ---- declined: the old skip stays, with a reason ---------------------------

@pytest.mark.parametrize("conf,spec", [
    ("http { server { listen 80; location /a/ { alias /x/; } } }", "GET /a/b"),
    ("http { server { listen 80; location / { root /x/$host; } } }", "GET /b"),
    ("http { server { listen 80; root /x; location / { autoindex on; } } }", "GET /"),
    ("http { server { listen 80; location /s { stub_status; } } }", "GET /s"),
    ("http { server { listen 80; root /x; location / { } } }", "POST /b"),
])
def test_unmodelled_cases_decline(conf, spec):
    out = fs_route(conf, spec)
    assert out.kind == "static"


# ---- engine fixes found by the filesystem measurement ----------------------

def test_flagless_location_rewrite_searches_locations_again():
    conf = """http { server { listen 80;
      location /d/ { rewrite ^/d/(.*)$ /e/$1; }
      location /e/ { return 200 "E"; } } }"""
    out = route(conf, "GET /d/x").outcome
    assert out.status == 200 and out.body == "E"


def test_break_cancels_the_location_search():
    conf = """http { server { listen 80;
      location /c/ { rewrite ^/c/(.*)$ /e/$1; break; return 200 "C"; }
      location /e/ { return 200 "E"; } } }"""
    assert route(conf, "GET /c/x").outcome.body == "C"


def test_rewrite_last_in_named_location_rematches():
    conf = """http { server { listen 80;
      location @n { rewrite ^ /b/x last; }
      location /b/ { return 200 "B"; }
      location /f/ { error_page 404 = @n; return 404; } } }"""
    out = route(conf, "GET /f/y").outcome
    assert out.status == 200 and out.body == "B"


def test_server_name_is_the_primary_name():
    conf = """http { server { listen 80; server_name www.a.test a.test;
      return 301 https://$server_name$request_uri; } }"""
    out = route(conf, "GET /p -H 'Host: a.test'").outcome
    assert out.location_header == "https://www.a.test/p"
