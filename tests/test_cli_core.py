# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""The open CLI — the surface the published package actually exposes.

This is what a user runs. It shipped at 25% line coverage, which is the wrong
number for the front door of an open-source tool: a broken flag or a wrong exit
code here is the first thing anyone sees, and `audit` is advertised as
CI-friendly, so its exit codes are part of the contract.
"""

from __future__ import annotations

import json

import pytest

from routesim.cli_core import main

CONF = """
http {
    upstream app { server 10.0.0.1:80; }
    server {
        listen 80 default_server;
        server_name example.com;
        location /admin/ { return 403; }
        location ~ \\.php$ { proxy_pass http://app; }
        location / { proxy_pass http://app; }
    }
}
"""

CLEAN_CONF = """
http {
    server {
        listen 80 default_server;
        server_name example.com;
        location / { return 200; }
    }
}
"""


@pytest.fixture
def conf(tmp_path):
    p = tmp_path / "nginx.conf"
    p.write_text(CONF)
    return str(p)


@pytest.fixture
def clean_conf(tmp_path):
    p = tmp_path / "clean.conf"
    p.write_text(CLEAN_CONF)
    return str(p)


# ---- explain ---------------------------------------------------------------

def test_explain_traces_a_request(conf, capsys):
    code = main(["explain", "-c", conf, "-r", 'GET /admin/x.php -H Host:example.com'])
    out = capsys.readouterr().out
    assert code == 0
    assert "OUTCOME" in out and "PROXY" in out


def test_explain_json_is_machine_readable(conf, capsys):
    code = main(["explain", "-c", conf, "-r", "GET / -H Host:example.com", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert "outcome" in payload and payload["outcome"]["kind"] == "proxy"


def test_explain_shows_the_shadowing_that_decided_the_match(conf, capsys):
    """The headline behaviour: a regex beating a prefix, and saying so."""
    main(["explain", "-c", conf, "-r", 'GET /admin/tool.php -H Host:example.com'])
    out = capsys.readouterr().out
    assert "\\.php$" in out
    assert "/admin/" in out          # the losing prefix is named


# ---- audit -----------------------------------------------------------------

def test_audit_exits_nonzero_on_findings(conf, capsys):
    """Advertised as CI-friendly, so this exit code is a contract."""
    code = main(["audit", "-c", conf])
    assert code == 1
    assert "regex-shadow" in capsys.readouterr().out


def test_audit_exits_zero_when_clean(clean_conf, capsys):
    code = main(["audit", "-c", clean_conf])
    assert code == 0
    assert "no shadowed or unreachable routes" in capsys.readouterr().out


def test_audit_json_carries_the_witness(conf, capsys):
    code = main(["audit", "-c", conf, "--json"])
    findings = json.loads(capsys.readouterr().out)
    assert code == 1 and findings
    assert findings[0]["kind"] == "regex-shadow"
    assert findings[0]["example_path"].endswith(".php")


def test_audit_json_is_an_empty_list_when_clean(clean_conf, capsys):
    code = main(["audit", "-c", clean_conf, "--json"])
    assert code == 0 and json.loads(capsys.readouterr().out) == []


# ---- parse -----------------------------------------------------------------

def test_parse_dumps_the_normalized_model(conf, capsys):
    code = main(["parse", "-c", conf])
    model = json.loads(capsys.readouterr().out)
    assert code == 0
    assert model["servers"][0]["server_name"] == ["example.com"]
    assert any(loc["pattern"] == "/admin/" for loc in model["servers"][0]["locations"])
    assert "app" in model["upstreams"]


# ---- error paths -----------------------------------------------------------

def test_a_missing_file_is_reported_not_traced_back(capsys):
    code = main(["audit", "-c", "/nonexistent/nginx.conf"])
    assert code == 2
    assert "no such file" in capsys.readouterr().err


def test_a_broken_config_is_reported(tmp_path, capsys):
    bad = tmp_path / "bad.conf"
    bad.write_text("http { server { listen 80;")      # unclosed braces
    code = main(["audit", "-c", str(bad)])
    assert code == 2
    assert "config error" in capsys.readouterr().err


def test_an_unknown_command_is_rejected_by_argparse(conf):
    with pytest.raises(SystemExit):
        main(["not-a-command", "-c", conf])


# ---- the seam --------------------------------------------------------------

def test_dispatch_declines_commands_it_does_not_own():
    """The private CLI relies on this: anything outside COMMANDS falls through
    so it can handle the command itself."""
    from routesim.cli_core import COMMANDS, dispatch

    args = type("A", (), {"command": "bench-run"})()
    assert dispatch(args) == 1
    assert set(COMMANDS) == {"explain", "audit", "equiv", "parse"}


def test_register_adds_exactly_the_open_commands():
    import argparse

    from routesim.cli_core import register

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    register(sub)
    assert set(sub.choices) == {"explain", "audit", "equiv", "parse"}


def test_help_does_not_leak_internals(capsys):
    """`--help` is the first thing a user of the published package sees. It
    used to print the module docstring, which is written for maintainers and
    mentions the private superset this package is carved out of."""
    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    assert "Predict how a request flows" in out
    for internal in ("private superset", "register()", "dispatch()", "seam"):
        assert internal not in out, internal


def test_help_shows_every_open_command(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    for cmd in ("explain", "audit", "equiv", "parse"):
        assert cmd in out
    assert "non-zero" in out                # the CI contract is documented


# ---- hostile and mistaken input -------------------------------------------------

import subprocess as _sp
import sys as _sys

import pytest as _pytest

from routesim.engine.request import RequestSpecError, parse_request


@_pytest.mark.parametrize("spec", [
    "",                       # an unset variable in a CI script
    "   ",
    "GET",                    # used to be simulated as a path called "GET"
    "GET users",              # nginx answers 400
    "GET /'",                 # unbalanced quote: was a ValueError traceback
    "GET / --port abc",       # was a ValueError traceback
    "GET / --port 0",
    "GET / --port 70000",
    "GET / -H Host",          # header without a colon was silently dropped
    "GET / -H",
    "G@T /",
])
def test_malformed_request_specs_are_errors(spec):
    with _pytest.raises(RequestSpecError):
        parse_request(spec)


@_pytest.mark.parametrize("spec, method, uri", [
    ("/x", "GET", "/x"),
    ("get /x", "GET", "/x"),
    ("POST http://a.example/x?y", "POST", "http://a.example/x?y"),
    ("-X DELETE /x", "DELETE", "/x"),
])
def test_well_formed_shorthand_still_works(spec, method, uri):
    r = parse_request(spec)
    assert (r.method, r.uri) == (method, uri)


def _run(*args, **kw):
    return _sp.run([_sys.executable, "-c", "import sys; from routesim.cli_core import main; sys.exit(main(sys.argv[1:]))", *args],
                   capture_output=True, text=True, **kw)


def test_explain_reports_a_bad_request_without_a_traceback(tmp_path):
    conf = tmp_path / "c.conf"
    conf.write_text("http { server { listen 80; location / { return 200; } } }")
    r = _run("explain", "-c", str(conf), "-r", "GET users")
    assert r.returncode == 2 and "Traceback" not in r.stderr
    assert "must start with /" in r.stderr


@_pytest.mark.parametrize("limit", ["0", "-5", "lots"])
def test_equiv_refuses_a_limit_that_checks_nothing(tmp_path, limit):
    conf = tmp_path / "c.conf"
    conf.write_text("http { server { listen 80; location / { return 200; } } }")
    r = _run("equiv", str(conf), str(conf), "--limit", limit)
    assert r.returncode == 2 and "--limit" in r.stderr


def test_a_directory_is_not_a_config(tmp_path):
    r = _run("audit", "-c", str(tmp_path))
    assert r.returncode == 2 and "is a directory" in r.stderr


def test_closing_the_pipe_early_is_not_a_crash(tmp_path):
    conf = tmp_path / "big.conf"
    conf.write_text("http { server { listen 80;\n" + "\n".join(
        f"location /p{i}/ {{ return 200; }}" for i in range(3000)) + "\n} }")
    p = _sp.Popen([_sys.executable, "-c", "import sys; from routesim.cli_core import main; "
                   "sys.exit(main(sys.argv[1:]))", "parse", "-c", str(conf)],
                  stdout=_sp.PIPE, stderr=_sp.PIPE)
    p.stdout.readline()
    p.stdout.close()                       # what `| head -1` does
    err = p.stderr.read().decode()
    p.wait(timeout=60)
    assert "Traceback" not in err
