# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Configs nginx refuses to load, and what routesim does with them.

Before this, routesim simulated them happily: a CI gate could pass a change
that would have taken the site down at reload. Every case was checked with
``nginx -t`` (1.28.3): the ones under ``REFUSED`` fail it and the ones under
``ACCEPTED`` pass it.
"""

import os
import subprocess
import sys

import pytest

from routesim.audit import audit_config
from routesim.config import load_string

SERVER = "http {{ server {{ listen 80;\n{} \n}} }}"

REFUSED = {
    "duplicate-prefix": ("location /x {return 200;} location /x {return 201;}",
                         "duplicate-location"),
    "caret-and-plain": ("location ^~ /x {return 200;} location /x {return 201;}",
                        "duplicate-location"),
    "duplicate-exact": ("location = /x {return 200;} location = /x {return 201;}",
                        "duplicate-location"),
    "duplicate-nested": ("location /x {location /x/a {return 1;} location /x/a {return 2;}}",
                         "duplicate-location"),
    "return-1000": ("location / {return 1000;}", "return"),
    "return-word": ("location / {return abc;}", "return"),
    "return-relative-url": ("location / {return /rel;}", "return"),
    "port-too-big": ("listen 65536;", "listen"),
    "port-zero": ("listen 0;", "listen"),
    "port-not-a-number": ("listen *:abc;", "listen"),
    "ipv6-port-too-big": ("listen [::]:99999;", "listen"),
    "regex-unclosed": ("location ~ ^(x {return 200;}", "regex"),
    "regex-bad-range": ("location ~ [z-a] {return 200;}", "regex"),
    "regex-dup-name": ("location ~ (?<n>x)(?<n>y) {return 200;}", "regex"),
    "token-4095": ("location / {return 200 '" + "a" * 4095 + "';}", "token"),
}

ACCEPTED = {
    "duplicate-regex": "location ~ ^/a$ {return 200;} location ~ ^/a$ {return 201;}",
    "duplicate-named": "location @n {return 200;} location @n {return 201;}",
    "exact-and-prefix": "location = /x {return 200;} location /x {return 201;}",
    "return-0": "location / {return 0;}",
    "return-999": "location / {return 999;}",
    "return-url": "location / {return https://example.com;}",
    "return-scheme-url": "location / {return $scheme://x;}",
    "port-65535": "listen 65535;",
    "unix-socket": "listen unix:/tmp/s;",
    "token-4094": "location / {return 200 '" + "a" * 4094 + "';}",
    "regex-possessive": "location ~ ^/a++$ {return 200;}",
    "regex-atomic": "location ~ ^/(?>a)$ {return 200;}",
    "regex-quoted": "location ~ ^/\\Qa.b\\E$ {return 200;}",
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_refused_configs_are_refused(name):
    body, kind = REFUSED[name]
    cfg = load_string(SERVER.format(body))
    assert [r.kind for r in cfg.refusals] == [kind]


@pytest.mark.parametrize("name", sorted(ACCEPTED))
def test_accepted_configs_are_accepted(name):
    assert load_string(SERVER.format(ACCEPTED[name])).refusals == []


def test_arity_errors_are_caught_by_the_parser_itself():
    from routesim.config import ConfigError
    with pytest.raises(ConfigError, match="number of arguments"):
        load_string(SERVER.format("location / {return 200 a b;}"))


def test_upstream_without_servers_is_refused():
    cfg = load_string("http { upstream u { } server { listen 80; "
                      "location / { proxy_pass http://u; } } }")
    assert [r.kind for r in cfg.refusals] == ["upstream"]


def test_byte_order_mark_is_refused(tmp_path):
    from routesim.config import load_file
    p = tmp_path / "bom.conf"
    p.write_bytes(b"\xef\xbb\xbfhttp { server { listen 80; } }")
    assert [r.kind for r in load_file(str(p)).refusals] == ["bom"]


def _cli(*args):
    return subprocess.run([sys.executable, "-c", "import sys; from routesim.cli_core import main; sys.exit(main(sys.argv[1:]))", *args],
                          capture_output=True, text=True,
                          env={**os.environ, "NO_COLOR": "1"})


def test_explain_stops_on_a_refused_config(tmp_path):
    p = tmp_path / "bad.conf"
    p.write_text(SERVER.format("location / {return 1000;}"))
    r = _cli("explain", "-c", str(p), "-r", "GET /")
    assert r.returncode == 2
    assert "nginx would refuse" in r.stderr and "1000" in r.stderr


def test_equiv_fails_the_gate_when_the_new_config_would_not_load(tmp_path):
    good, bad = tmp_path / "good.conf", tmp_path / "bad.conf"
    good.write_text(SERVER.format("location /x {return 200;}"))
    bad.write_text(SERVER.format("location /x {return 200;} location ^~ /x {return 201;}"))
    r = _cli("equiv", str(good), str(bad))
    assert r.returncode == 2
    assert "duplicate location" in r.stderr


def test_audit_reports_refusals_as_errors():
    cfg = load_string(SERVER.format(
        "listen 0; location ^~ /x {return 200;} location /x {return 201;}"))
    findings = audit_config(cfg)
    kinds = {(f.kind, f.severity) for f in findings}
    assert ("nginx-refuses", "error") in kinds        # the port
    dup = [f for f in findings if f.kind == "duplicate"]
    assert dup and "will not start" in dup[0].message  # ^~ /x vs /x


def test_audit_still_calls_a_duplicate_regex_dead_not_fatal():
    cfg = load_string(SERVER.format(
        "location ~ ^/a$ {return 200;} location ~ ^/a$ {return 201;}"))
    dup = [f for f in audit_config(cfg) if f.kind == "duplicate"]
    assert dup and "dead" in dup[0].message and "will not start" not in dup[0].message
