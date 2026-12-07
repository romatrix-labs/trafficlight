# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Large configs: correct, and fast enough to run in CI.

Location matching and server selection each scanned every candidate for every
request, and audit / equiv fire a request per location, so both were
quadratic: 20,000 locations never finished an audit, and 5,000 virtual
servers took 26 s for one equiv. The bounds below are loose on purpose -- they
catch a return to quadratic behaviour, not a slow machine.
"""

import time

from conftest import route
from routesim.audit import audit_config
from routesim.config import load_string
from routesim.equiv import compare_configs


def _locations(n, edit=None):
    lines = []
    for i in range(n):
        body = edit if (edit and i == n - 1) else f"return 200 {i};"
        lines.append(f"location /p{i}/ {{ {body} }}")
    return "http { server { listen 80; server_name a;\n" + "\n".join(lines) + "\n} }"


def test_audit_of_20000_locations_is_linear():
    cfg = load_string(_locations(20000))
    start = time.monotonic()
    assert audit_config(cfg) == []
    assert time.monotonic() - start < 30


def test_lookup_in_a_large_level_still_picks_the_longest_prefix():
    conf = _locations(5000).replace(
        "location /p4999/", "location /p4999/deep/ { return 200 deep; } location /p4999/")
    assert route(conf, "GET /p4999/deep/x").outcome.body == "deep"
    assert route(conf, "GET /p4999/x").outcome.body == "4999"
    assert route(conf, "GET /p12/").outcome.body == "12"


def test_equiv_finds_one_edited_block_among_20000():
    # The request limit used to fill with probes for untouched locations,
    # so the one real change was never tried and the gate passed.
    before = load_string(_locations(20000))
    after = load_string(_locations(20000, edit='return 201 "changed";'))
    start = time.monotonic()
    result = compare_configs(before, after, limit=4000)
    assert time.monotonic() - start < 60
    assert result.diverging >= 1
    assert any("/p19999/" in str(f) for f in result.findings)


def test_server_selection_among_5000_virtual_servers():
    servers = "\n".join(
        f"server {{ listen 80; server_name h{i}.x; location / {{ return 200 {i}; }} }}"
        for i in range(5000))
    conf = ("http { server { listen 80 default_server; return 444; }\n"
            "server { listen 80; server_name *.wild.x; return 200 wild; }\n"
            + servers + " }")
    assert route(conf, "GET / -H Host:h4321.x").outcome.body == "4321"
    assert route(conf, "GET / -H Host:a.wild.x").outcome.body == "wild"
    assert route(conf, "GET / -H Host:nobody.x").outcome.status == 444
    cfg = load_string(conf)
    start = time.monotonic()
    compare_configs(cfg, cfg, limit=4000)
    assert time.monotonic() - start < 30


def test_exact_server_name_beats_wildcard_and_regex_and_first_one_wins():
    conf = """http {
      server { listen 80; server_name ~^api\\.; return 200 regex; }
      server { listen 80; server_name *.example.com; return 200 wild; }
      server { listen 80; server_name api.example.com; return 200 first; }
      server { listen 80; server_name API.example.com; return 200 second; }
    }"""
    assert route(conf, "GET / -H Host:api.example.com").outcome.body == "first"
