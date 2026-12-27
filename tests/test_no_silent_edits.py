# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""No edit may be ignored without a word.

0.2.2 answered "no divergences" with nothing under Not verified for most of
these edits, among them an upstream moved to another machine and an http-level `deny`
removed. Each case is checked in both directions: the edit made, and undone.
"""

import pytest

from routesim import evaluate, load_string, parse_request
from routesim.equiv import compare_configs

CONF = """http { %(http)s
upstream up { server 10.0.0.1:80; server 10.0.0.2:80; }
map $host $be { default up; b.com other; }
geo $g { default 0; 192.0.2.1 1; }
server { listen 80; server_name a.com; root /srv; %(srv)s
 location /api/ { proxy_pass http://up; %(api)s }
 location /static/ { %(st)s }
 location /v/ { proxy_pass http://$be; if ($g) { return 403; } }
 location @fb { proxy_pass http://up; }
 location / { try_files $uri @fb; }
} } %(main)s"""
EMPTY = dict(http="", srv="", api="", st="", main="")


def conf(replace=None, **parts):
    text = CONF % {**EMPTY, **parts}
    if replace:
        assert replace[0] in text
        text = text.replace(*replace)
    return load_string(text)


def compare(a, b):
    return compare_configs(a, b)


#: edits that send traffic, or a file, somewhere else: must fail the gate
ROUTING = [
    dict(replace=("root /srv", "root /other")),
    dict(srv="index home.php;"),
    dict(st="alias /x/;"),
    dict(replace=("try_files $uri @fb", "try_files $uri $uri/ @fb")),
    dict(replace=("try_files $uri @fb", "try_files $uri /i.html")),
    dict(replace=("try_files $uri @fb", "try_files $uri =404")),
    dict(replace=("location @fb { proxy_pass http://up", "location @fb { proxy_pass http://zz")),
    dict(replace=("10.0.0.1", "10.0.0.9")),
    dict(replace=("10.0.0.2:80", "10.0.0.2:80 down")),
    dict(replace=("/api/ { proxy_pass http://up", "/api/ { proxy_pass https://up")),
    dict(replace=("default up;", "default up2;")),
    dict(st="internal;"),
    dict(st="return 200 hi;"),
    dict(st="location /static/p/ { deny all; }"),
    dict(st=r"location ~ \.php$ { return 403; }"),
]

#: edits that must at least be named
DECLARED = [
    dict(replace=("server 10.0.0.2:80", "server 10.0.0.2:80 weight=5")),
    dict(replace=("upstream up {", "upstream up { ip_hash;")),
    dict(replace=("b.com other;", "b.com other; c.com third;")),
    dict(replace=("192.0.2.1 1;", "192.0.2.1 1; 192.0.2.2 1;")),
    dict(main="stream { server { listen 53; proxy_pass 10.0.0.1:53; } }"),
] + [dict([kv]) for kv in [
    ("http", "deny 192.0.2.4;"), ("srv", "deny 192.0.2.4;"),
    ("http", 'auth_basic "x"; auth_basic_user_file /h;'),
    ("http", "auth_request /auth;"), ("api", "auth_request /auth;"),
    ("http", "add_header X-A 1;"), ("srv", "add_header X-A 1;"),
    ("http", "proxy_set_header X-A 1;"), ("http", "ssl_protocols TLSv1.3;"),
    ("srv", "error_page 404 /404.html;"), ("api", "error_page 502 /m.html;"),
    ("api", "proxy_intercept_errors on;"), ("api", "proxy_redirect http://x/ /;"),
    ("api", "limit_except GET { deny all; }"), ("st", "default_type text/plain;"),
    ("api", "proxy_cache z;"), ("api", "proxy_method POST;"),
    ("api", "proxy_ssl_verify on;"), ("api", "proxy_cookie_path / /x;"),
    ("http", "gzip on;"), ("srv", "absolute_redirect off;"), ("srv", "http2 on;"),
    ("srv", "set $x 1;"), ("st", "stub_status;"), ("st", "dav_methods PUT DELETE;"),
    ("http", "set_real_ip_from 10.0.0.0/8;"), ("st", "disable_symlinks on;"),
    ("api", 'auth_jwt "r";'), ("api", "third_party_module on;"),
]]


@pytest.mark.parametrize("edit", ROUTING, ids=str)
def test_a_routing_edit_fails_the_gate_both_ways(edit):
    assert compare(conf(), conf(**edit)).exit_code("high") == 1
    assert compare(conf(**edit), conf()).exit_code("high") == 1


@pytest.mark.parametrize("edit", DECLARED, ids=str)
def test_every_other_edit_is_named_both_ways(edit):
    for a, b in ((conf(), conf(**edit)), (conf(**edit), conf())):
        cmp = compare(a, b)
        assert cmp.findings or any(u.side != "both" for u in cmp.unsimulable)


def test_nothing_is_reported_for_an_unchanged_config():
    cmp = compare(conf(), conf())
    assert not cmp.findings and all(u.side == "both" for u in cmp.unsimulable)


def test_logging_is_the_only_thing_ignored():
    cmp = compare(conf(), conf(srv="access_log off; error_log /x; rewrite_log on;"))
    assert not cmp.findings and all(u.side == "both" for u in cmp.unsimulable)


# ---- header inheritance, measured on nginx 1.24.0 --------------------------

HEADERS = """http { add_header X-Http 1; server { listen 80; server_name a;
  add_header X-Srv 1; proxy_set_header Host orig;
  location / { %s proxy_pass http://b; }
  location /out { add_header X-Out 1; location /out/in { return 200 in; } } } }"""


@pytest.mark.parametrize("extra, path, expected", [
    ("", "/", {"X-Srv": "1"}),
    ("add_header X-Loc 1;", "/", {"X-Loc": "1"}),
    ("", "/out/in", {"X-Out": "1"}),
])
def test_add_header_replaces_what_the_outer_scope_set(extra, path, expected):
    trace = evaluate(load_string(HEADERS % extra), parse_request(f"GET {path} -H Host:a"))
    assert trace.headers_added == expected


def test_a_new_header_that_discards_inherited_ones_says_so():
    """`add_header` in a location silently drops the server's; so does
    `proxy_set_header`, which here changes the Host the backend sees."""
    new = "add_header X-New 1; proxy_set_header X-B 1;"
    cmp = compare(load_string(HEADERS % ""), load_string(HEADERS % new))
    text = " ".join(f.before for f in cmp.findings if f.cls == "D9")
    assert "X-Srv 1" in text and "proxy_set_header Host orig" in text


# ---- --strict --------------------------------------------------------------

def run_diff(tmp_path, before, after, *flags):
    from routesim.trafficlight import main
    a, b = tmp_path / "a.conf", tmp_path / "b.conf"
    a.write_text(before)
    b.write_text(after)
    return main(["diff", str(a), str(b), *flags])


PLAIN = "server { listen 80; server_name a.com; %s location / { return 200 a; } }"


def test_strict_fails_an_edit_that_could_not_be_verified(tmp_path, capsys):
    edit = PLAIN % "if ($http_user_agent ~ bot) { return 403; }"
    assert run_diff(tmp_path, PLAIN % "", edit) == 0
    assert "1 edit not verified; --strict makes this fail" in capsys.readouterr().out
    assert run_diff(tmp_path, PLAIN % "", edit, "--strict") == 1
    assert "exit 1" in capsys.readouterr().out


def test_strict_json_agrees_with_the_exit_code(tmp_path, capsys):
    import json
    assert run_diff(tmp_path, PLAIN % "", PLAIN % "gzip on;", "--strict", "--json") == 1
    report = json.loads(capsys.readouterr().out)
    assert (report["exit_code"], report["strict"], report["unverified_edits"]) == (1, True, 1)


def test_strict_passes_an_unchanged_config_with_unevaluated_rules(tmp_path):
    conf = PLAIN % "deny 192.0.2.1; include absent.inc;"
    assert run_diff(tmp_path, conf, conf, "--strict", "--allow-missing-includes") == 0


def test_strict_fails_an_include_that_only_one_side_has(tmp_path):
    flags = ("--strict", "--allow-missing-includes")
    assert run_diff(tmp_path, PLAIN % "", PLAIN % "include absent.inc;", *flags) == 1


# ---- locations a request only passes through -------------------------------

PASSING = """http { server { listen 80; server_name a.com;
  location /old { rewrite ^/old(.*)$ /new$1 last; proxy_pass http://b; %s }
  location / { return 404; } } }"""


@pytest.mark.parametrize("edit", ["limit_except GET { deny all; }", "proxy_cache z;"])
def test_an_edit_in_a_location_that_only_rewrites_is_named(edit):
    """nginx refuses a POST to /old here (measured on 1.28.3) although every
    GET leaves the block. Found by the edit fuzzer; 0.2.3 said nothing."""
    for a, b in ((PASSING % "", PASSING % edit), (PASSING % edit, PASSING % "")):
        cmp = compare(load_string(a), load_string(b))
        assert cmp.unverified_edits == 1
        assert "rewritten on" in cmp.unsimulable[0].reasons[0]


def test_logging_in_such_a_location_is_still_ignored():
    cmp = compare(load_string(PASSING % ""), load_string(PASSING % "access_log off;"))
    assert cmp.unverified_edits == 0
