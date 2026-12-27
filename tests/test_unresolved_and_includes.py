# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Variables the engine cannot determine must be declared, never read as empty.

`geo` semantics here were measured on nginx 1.24.0.
"""

import json

import pytest

from conftest import route
from routesim import evaluate, load_string, parse_request
from routesim.cli_core import main
from routesim.equiv import compare_configs
from routesim.equiv.output import render_text

SITE = """http { %s
server { listen 80; server_name a.com; %s
  location / { proxy_pass http://127.0.0.1:9000; }
  location /admin/ { proxy_pass http://127.0.0.1:9001; }
} }"""
OFFICE = "geo $off { default 0; 203.0.113.0/24 1; }"
GUARD = OFFICE + ' map "$off:$uri" $deny { default 0; "~^0:/admin(/|$)" 1; }'
DENY = "if ($deny) { return 403; }"


def pair(before, after):
    return compare_configs(load_string(before), load_string(after))


def unresolved(conf, spec):
    return evaluate(load_string(conf), parse_request(spec)).unresolved


# ---- geo -------------------------------------------------------------------

def test_an_added_geo_guard_is_a_divergence():
    """0.2.2 answered "no divergences", exit 0, with nothing under Not verified."""
    cmp = pair(SITE % ("", ""), SITE % (GUARD, DENY))
    assert cmp.exit_code() == 1
    d5 = [f for f in cmp.findings if f.cls == "D5"]
    assert d5 and all("return 403" in f.after for f in d5)
    assert all(w.path.startswith("/admin") for f in d5 for w in f.witnesses)


def test_a_removed_geo_guard_is_a_divergence():
    assert pair(SITE % (GUARD, DENY), SITE % ("", "")).exit_code() == 1


def test_a_denylist_that_spares_the_simulated_client_is_not_verified():
    """The one client simulated sees no change, so this must be declared."""
    bad = "geo $bad { default 0; 198.51.100.0/24 1; }"
    cmp = pair(SITE % ("", ""), SITE % (bad, "if ($bad) { return 403; }"))
    assert not cmp.findings
    assert any("$bad" not in r and "geo" in r for u in cmp.unsimulable for r in u.reasons)
    text = render_text(cmp, "a", "b")
    assert "could not be verified" in text and "\u2713 no divergences" not in text


def test_dropping_a_denylist_is_d12():
    bad = "geo $bad { default 0; 198.51.100.0/24 1; }"
    cmp = pair(SITE % (bad, "if ($bad) { return 403; }"), SITE % ("", ""))
    assert "D12" in {f.cls for f in cmp.findings}
    assert cmp.exit_code() == 1


def test_only_requests_that_depend_on_geo_are_marked():
    """One guarded path must not mark the whole site as not verified."""
    conf = SITE % (GUARD, DENY)
    assert unresolved(conf, "GET / -H Host:a.com") == {}
    assert "$off" in unresolved(conf, "GET /admin/x -H Host:a.com")


@pytest.mark.parametrize("block, value", [
    ("10.0.0.0/8 a;", ""),
    ("default d; 10.0.0.0/8 a;", "d"),
    ("0.0.0.0/0 z; 10.0.0.0/8 a;", "z"),
    ("default d; 0.0.0.0/0 z;", "z"),
])
def test_geo_default_matches_nginx(block, value):
    conf = 'http { geo $g { %s } server { listen 80; return 200 "[$g]"; } }' % block
    assert route(conf, "GET /").outcome.body == f"[{value}]"


def test_a_geo_value_copied_by_set_is_still_declared():
    conf = SITE % (OFFICE + ' map "$copy:$uri" $deny { default 0; "~^0:/admin" 1; }',
                   "set $copy $off; " + DENY)
    assert "$off" in unresolved(conf, "GET /admin/ -H Host:a.com")


# ---- other variables -------------------------------------------------------

def test_a_module_variable_in_a_condition_is_declared():
    conf = SITE % ("", "if ($geoip2_country = CN) { return 403; }")
    assert "$geoip2_country" in unresolved(conf, "GET / -H Host:a.com")


def test_an_unknown_variable_behind_error_page_is_declared():
    conf = """http { server { listen 80; error_page 418 = @b; location / { return 418; }
      location @b { proxy_pass http://$from_module; } } }"""
    assert "$from_module" in unresolved(conf, "GET /")


def test_values_nginx_leaves_empty_are_predictions_not_gaps():
    conf = """http { server { listen 80;
      if ($arg_z) { set $u 1; }
      location / { if ($u) { return 403; } if ($cookie_sid) { return 401; }
                   if ($https) { return 402; } return 200 "[$u]"; } } }"""
    trace = route(conf, "GET /")
    assert trace.outcome.body == "[]"
    assert trace.unresolved == {}
    assert route(conf, 'GET / -H "Cookie: a=1; sid=9"').outcome.status == 401


def test_a_header_only_use_is_not_a_routing_gap():
    conf = """http { server { listen 80; set $ip $remote_addr;
      add_header X-Client $remote_addr; location / { proxy_pass http://b; } } }"""
    assert unresolved(conf, "GET /") == {}


# ---- includes --------------------------------------------------------------

FRAG = 'server { listen 80; server_name f.test; %s location / { return 200 "a"; } }'


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return str(path)


def test_relative_include_next_to_a_fragment(tmp_path, capsys):
    write(tmp_path / "block.inc", "location /secret { return 403; }")
    a = write(tmp_path / "a.conf", FRAG % "")
    b = write(tmp_path / "b.conf", FRAG % "include block.inc;")
    assert main(["equiv", a, b]) == 1
    assert "/secret" in capsys.readouterr().out
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.conf", "b.conf", "block.inc"]


def test_conf_d_fragment_resolves_against_the_nginx_conf_directory(tmp_path, capsys):
    write(tmp_path / "nginx.conf", "events {}")
    write(tmp_path / "snip.inc", "location /right { return 403; }")
    write(tmp_path / "conf.d/snip.inc", "location /wrong { return 403; }")
    a = write(tmp_path / "conf.d/a.conf", FRAG % "")
    b = write(tmp_path / "conf.d/b.conf", FRAG % "include snip.inc;")
    assert main(["equiv", a, b]) == 1
    out = capsys.readouterr().out
    assert "/right" in out and "/wrong" not in out


@pytest.mark.parametrize("name", ["fastcgi_params", "/no/such/dir/mime.types"])
def test_a_missing_stock_include_is_disclosed_not_fatal(tmp_path, capsys, name):
    a = write(tmp_path / "a.conf", FRAG % f"include {name};")
    assert main(["equiv", a, a]) == 0
    assert f"include {name}: not found" in capsys.readouterr().out


def test_a_missing_custom_include_is_named_and_fatal(tmp_path, capsys):
    a = write(tmp_path / "a.conf", FRAG % "include routes.inc;")
    assert main(["equiv", a, a]) == 2
    err = capsys.readouterr().err
    assert "included file not found: routes.inc" in err
    assert "not allowed here" not in err


def test_allow_missing_includes_reports_a_one_sided_include(tmp_path, capsys):
    a = write(tmp_path / "a.conf", FRAG % "")
    b = write(tmp_path / "b.conf", FRAG % "include routes.inc;")
    assert main(["equiv", a, b, "--allow-missing-includes"]) == 0
    assert "included 0x before and 1x after" in capsys.readouterr().out
    main(["equiv", a, b, "--allow-missing-includes", "--json"])
    assert json.loads(capsys.readouterr().out)["missing_includes"] == {"after": ["routes.inc"]}


def test_a_real_syntax_error_is_still_an_error(tmp_path):
    a = write(tmp_path / "a.conf", "http { include mime.types; server { listen 80 } }")
    assert main(["equiv", a, a, "--allow-missing-includes"]) == 2


# ---- rules that are not locations ------------------------------------------

ONE = """http { %s server { listen 80; server_name a.com; %s
  location / { proxy_pass http://127.0.0.1:9; } } }"""


@pytest.mark.parametrize("http, server", [
    ("", "rewrite ^/old/(.*) /new/$1 permanent;"),
    ("", "if ($uri ~ ^/secret) { return 403; }"),
    ("", "if ($request_uri = /exact) { return 403; }"),
    ('map $uri $go { default ""; /from /to; }', "if ($go) { return 301 $go; }"),
    (GUARD, DENY),
])
def test_a_path_named_only_by_a_rule_is_requested(http, server):
    """Each of these was "no divergences ... covering 100%", exit 0."""
    assert pair(ONE % ("", ""), ONE % (http, server)).exit_code() == 1


def test_an_alternative_added_to_a_rule_is_requested():
    a = ONE % ("", "if ($uri ~ ^/(a|b)$) { return 403; }")
    b = ONE % ("", "if ($uri ~ ^/(a|b|secret)$) { return 403; }")
    cmp = pair(a, b)
    assert cmp.exit_code() == 1
    assert any(w.path == "/secret" for f in cmp.findings for w in f.witnesses)


@pytest.mark.parametrize("rule", [
    "if ($http_user_agent ~* bot) { return 403; }",
    "if ($request_method = POST) { return 405; }",
])
def test_an_edited_rule_no_request_satisfied_is_not_verified(rule):
    cmp = pair(ONE % ("", ""), ONE % ("", rule))
    assert not cmp.findings
    assert [u.side for u in cmp.unsimulable] == ["after"]
    assert "no generated request satisfied" in cmp.unsimulable[0].reasons[0]


def test_an_unchanged_rule_is_not_listed():
    conf = ONE % ("", "if ($http_user_agent ~* bot) { return 403; }")
    assert pair(conf, conf).unsimulable == []


def test_unused_map_entries_are_reported_once_per_map():
    m = "map $http_x $y { default 0; a 1; b 1; c 1; d 1; }"
    cmp = pair(ONE % ("", ""), ONE % (m, "if ($y) { return 403; }"))
    maps = [u for u in cmp.unsimulable if u.label.startswith("map ")]
    assert len(maps) == 1 and "and 1 more" in maps[0].reasons[0]
