# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Garbage, extreme and adversarial configs and requests.

The contract: every command either answers or says plainly why it cannot --
exit 0, 1 or 2 -- within a bounded time, and never with a traceback. Which
configs nginx itself refuses is tested in test_config_validation.py.
"""

import io
import os
import random
from contextlib import redirect_stderr, redirect_stdout

import pytest

from routesim.cli_core import main

H = "http {{ server {{ listen 80; server_name a;\n{}\n}} }}"

CONFIGS = {
    "empty": "",
    "whitespace": "  \n\t\n",
    "no-http": "events {}",
    "http-no-server": "http { }",
    "unbalanced-open": H.format("location / {"),
    "unbalanced-close": "http { } }",
    "missing-semicolon": H.format("location / { return 200 x }"),
    "nul-byte": H.format("location /\x00a { return 200; }"),
    "unicode": H.format("location /ünï/ { return 200 '✓'; } location ~ ^/日本 { return 201; }"),
    "crlf": H.format("location / { return 200; }").replace("\n", "\r\n"),
    "deep-nesting": H.format("location /a {" * 200 + "return 200;" + "}" * 200),
    "redos": H.format("location ~ ^(a+)+$ { return 200; } location / { return 404; }"),
    "rewrite-loop": H.format("location / { rewrite ^(.*)$ $1 last; }"),
    "rewrite-ping-pong": H.format("location /a { rewrite ^ /b last; } "
                                  "location /b { rewrite ^ /a last; }"),
    "try-files-loop": H.format("root /nonexistent; location / { try_files $uri @x; } "
                               "location @x { try_files $uri @x; }"),
    "error-page-loop": H.format("error_page 404 /404; location /404 { return 404; } "
                                "location / { return 404; }"),
    "set-cycle": H.format("location / { set $a $b; set $b $a; return 200 $a$b; }"),
    "if-chain": H.format("location / {" + "if ($uri ~ a) { set $v 1; }" * 300
                         + "return 200 $v; }"),
    "map-self-reference": ("http { map $m $m { default $m; } server { listen 80; "
                           "location / { return 200 $m; } } }"),
    "named-only": H.format("location @a { return 200; }"),
    "missing-include": H.format("include /nonexistent/*.conf; location / { return 200; }"),
    "proxy-to-variables": H.format("location / { proxy_pass http://$host$request_uri; }"),
    "unsupported-regex": H.format(r"location ~ (?R) { return 200; } location / { return 404; }"),
    "refused-by-nginx": H.format("location / { return 1000; } listen 0;"),
}

REQUESTS = [
    "GET /", "GET //", "GET /../../etc/passwd", "GET /%2e%2e/%2e%2e/", "GET /%00",
    "GET /%zz", "GET /%", "GET /a%2fb", "GET /ü", "GET /%C3%BC", "GET /%ff",
    "GET /" + "a" * 5000, "GET /" + "b/" * 2000, "GET /a;b", "GET /?" + "q=1&" * 2000,
    "GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
    "GET / -H Host:" + "h" * 300, "GET / -H Host:[::1]:80",
]


def _run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:          # argparse
            code = exc.code
    return code, out.getvalue(), err.getvalue()


@pytest.fixture(scope="module")
def conf_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("hostile")
    for name, text in CONFIGS.items():
        (d / f"{name}.conf").write_text(text, encoding="utf-8")
    (d / "binary.conf").write_bytes(random.Random(0).randbytes(4096))
    return d


def _names():
    return sorted(CONFIGS) + ["binary"]


@pytest.mark.parametrize("name", _names())
def test_audit_and_parse_never_crash(conf_dir, name):
    path = str(conf_dir / f"{name}.conf")
    for argv in (("audit", "-c", path), ("audit", "-c", path, "--json"),
                 ("parse", "-c", path)):
        code, _, err = _run(*argv)
        assert code in (0, 1, 2), (argv, code, err)
        assert "Traceback" not in err


@pytest.mark.parametrize("name", _names())
def test_explain_never_crashes_on_hostile_requests(conf_dir, name):
    path = str(conf_dir / f"{name}.conf")
    for spec in REQUESTS:
        code, _, err = _run("explain", "-c", path, "-r", spec)
        assert code in (0, 2), (spec, code, err)


# try_files loops depend on the filesystem, which `explain` does not resolve;
# test_integration_nginx.py checks them against nginx with a real tree.
@pytest.mark.parametrize("name", ["rewrite-loop", "rewrite-ping-pong", "error-page-loop"])
def test_loops_end_with_nginx_error_not_a_hang(conf_dir, name):
    code, out, err = _run("explain", "-c", str(conf_dir / f"{name}.conf"), "-r", "GET /a",
                          "--json")
    assert code == 0, err
    assert '"status": 500' in out or "cycle" in out or '"status": 404' in out


@pytest.mark.parametrize("name", _names())
def test_equiv_against_itself_never_crashes(conf_dir, name):
    path = str(conf_dir / f"{name}.conf")
    code, out, err = _run("equiv", path, path, "--limit", "300")
    assert code in (0, 2), (code, err)
    assert "Traceback" not in err


def test_mangled_configs_never_crash(conf_dir):
    """Random byte-level damage to a realistic config."""
    here = os.path.dirname(__file__)
    base = open(os.path.join(here, "..", "examples", "reverse-proxy.conf")).read()
    rng = random.Random(1)
    for i in range(150):
        chars = list(base)
        for _ in range(rng.randint(1, 8)):
            pos = rng.randrange(len(chars))
            op = rng.random()
            if op < 0.4:
                del chars[pos]
            elif op < 0.8:
                chars.insert(pos, rng.choice("{};\"'$~^*()[]\\ \n#"))
            else:
                chars[pos] = rng.choice("{};")
        p = conf_dir / f"mangled{i}.conf"
        p.write_text("".join(chars))
        for argv in (("audit", "-c", str(p)),
                     ("explain", "-c", str(p), "-r", "GET /api/x -H Host:api.example.com")):
            code, _, err = _run(*argv)
            assert code in (0, 1, 2), (i, argv, err)
