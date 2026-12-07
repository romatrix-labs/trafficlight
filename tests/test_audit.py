# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Audit: shadowed / unreachable route detection."""

from routesim import load_string
from routesim.audit import audit_config


def kinds(conf):
    return [f.kind for f in audit_config(load_string(conf))]


def test_detects_regex_shadowing_prefix():
    conf = """
    http { server { listen 80;
      location ~ \\.php$ { return 403; }
      location /uploads/ { proxy_pass http://storage; }
    } }
    """
    findings = audit_config(load_string(conf))
    shadow = [f for f in findings if f.kind == "regex-shadow"]
    assert shadow, "should flag /uploads/ leaking .php to the regex handler"
    assert shadow[0].location == "location /uploads/"
    assert shadow[0].example_path.endswith(".php")


def test_detects_unreachable_regex():
    conf = """
    http { server { listen 80;
      location ~ ^/api/ { proxy_pass http://api1; }
      location ~ ^/api/v2/ { proxy_pass http://api2; }
    } }
    """
    findings = audit_config(load_string(conf))
    unreachable = [f for f in findings if f.kind == "unreachable"]
    assert any("v2" in f.location for f in unreachable)


def test_detects_duplicate_location():
    conf = """
    http { server { listen 80;
      location /dup/ { return 200; }
      location /dup/ { return 201; }
    } }
    """
    assert "duplicate" in kinds(conf)


def test_caret_prefix_is_not_flagged_as_shadowed():
    conf = """
    http { server { listen 80;
      location ~ \\.php$ { return 403; }
      location ^~ /uploads/ { proxy_pass http://storage; }
    } }
    """
    # ^~ suppresses regex, so /uploads/ is safe -> no regex-shadow finding.
    assert "regex-shadow" not in kinds(conf)


def test_clean_config_has_no_findings():
    conf = """
    http { server { listen 80;
      location = /health { return 200; }
      location /api/ { proxy_pass http://api; }
      location / { return 404; }
    } }
    """
    assert audit_config(load_string(conf)) == []


def test_server_return_shadows_all_locations():
    conf = """
    http { server { listen 80;
      return 503;
      location / { return 200; }
    } }
    """
    assert "server-return" in kinds(conf)


def test_a_regex_spelling_out_the_whole_path_shadows_its_prefix():
    """`^/blog/(\\d+)$` takes `/blog/123` from `location /blog/`. The audit put
    the regex's path under the prefix again (`/blog/blog/1`), which never
    matches, so this whole kind of shadow went unreported -- until a frontier
    model, asked to find it, did."""
    from routesim.audit.shadow import audit_config
    from routesim.config import load_string
    cfg = load_string("""http { server { listen 80;
      location /blog/ { return 200 "p"; }
      location ~* '^/blog/(\\d+)$' { return 200 "r"; }
      location /img/ { return 200 "i"; }
      location ~ \\.png$ { return 200 "png"; }
    } }""")
    found = {(f.kind, f.location, f.example_path) for f in audit_config(cfg)}
    assert ("regex-shadow", "location /blog/", "/blog/1") in found
    assert ("regex-shadow", "location /img/", "/img/probe.png") in found
