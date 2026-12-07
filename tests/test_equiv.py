# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Behavioural equivalence: the D1-D12 taxonomy, coverage, and the gate.

Each class gets a config pair that differs in exactly one way, because the
point of a taxonomy is that a given change lands in a given class -- a test
that only asserts "something was found" would pass with every class collapsed
into one, which is the failure mode that makes a CI gate useless.
"""

from __future__ import annotations

import json

import pytest

from routesim import load_string
from routesim.equiv import (build_corpus, compare_configs, match_edges,
                            render_json, render_text)


def _pair(before: str, after: str, **kw):
    return compare_configs(load_string(before), load_string(after), **kw)


def _classes(cmp) -> set:
    return {f.cls for f in cmp.findings}


def _find(cmp, cls):
    matches = [f for f in cmp.findings if f.cls == cls]
    assert matches, f"expected a {cls} finding, got {sorted(_classes(cmp))}"
    return matches


BASE = """
http {
    upstream api { server 10.0.0.1:8080; }
    upstream alt { server 10.0.0.2:8080; }
    server {
        listen 80;
        server_name app.test;
        location /api/ { proxy_pass http://api/; }
        location / { return 200 "root"; }
    }
}
"""


# ---- the equivalence claim -------------------------------------------------

def test_a_config_is_equivalent_to_itself():
    cmp = _pair(BASE, BASE)
    assert cmp.findings == []
    assert cmp.identical == cmp.total > 0
    assert cmp.exit_code("critical") == 0


def test_the_verdict_is_always_qualified_by_the_corpus():
    """The tool must never say "no divergences" unqualified -- the corpus is
    what makes the statement checkable, and dropping it turns a measurement
    into a claim."""
    text = render_text(_pair(BASE, BASE), "a.conf", "b.conf")
    assert "no divergences across" in text
    assert "requests covering" in text
    assert "% of match edges" in text


def test_the_comparison_is_deterministic():
    first, second = _pair(BASE, BASE.replace("http://api/", "http://alt/")), None
    second = _pair(BASE, BASE.replace("http://api/", "http://alt/"))
    assert [f.as_dict() for f in first.findings] == [f.as_dict() for f in second.findings]
    assert first.total == second.total


def test_evaluating_one_side_does_not_disturb_the_other():
    """Both sides see the same request. If `evaluate` ever mutated it, the
    second side would be routed on a rewritten URI and every comparison would
    silently become meaningless -- so the symmetry is asserted directly."""
    forward = _pair(BASE, BASE.replace('return 200 "root"', 'return 404'))
    backward = _pair(BASE.replace('return 200 "root"', 'return 404'), BASE)
    assert _classes(forward) == _classes(backward)
    assert forward.total == backward.total


# ---- the taxonomy ----------------------------------------------------------

def test_d1_location_removed():
    after = BASE.replace("location /api/ { proxy_pass http://api/; }", "")
    cmp = _pair(BASE, after)
    assert "D1" in _classes(cmp)
    assert _find(cmp, "D1")[0].before == "location /api/"


def test_d2_upstream_target_changed():
    cmp = _pair(BASE, BASE.replace("proxy_pass http://api/", "proxy_pass http://alt/"))
    finding = _find(cmp, "D2")[0]
    assert (finding.before, finding.after) == ("api", "alt")
    assert finding.scope == "location /api/"


def test_d3_the_trailing_slash_regime_change():
    """`proxy_pass http://api/` strips the matched prefix; `http://api` does
    not. The text diff is one character and every URI reaching the backend
    changes."""
    cmp = _pair(BASE, BASE.replace("proxy_pass http://api/", "proxy_pass http://api"))
    finding = _find(cmp, "D3")[0]
    assert finding.count > 1
    assert finding.witnesses, "a D3 finding without a witness is not reproducible"


def test_d4_rewrite_chain_changed():
    before = BASE.replace("location / {", "location /old/ { rewrite ^/old/(.*)$ /api/$1 last; }\n        location / {")
    after = before.replace("/api/$1", "/api/v2/$1")
    assert "D4" in _classes(_pair(before, after))


def test_d5_terminal_action_changed():
    cmp = _pair(BASE, BASE.replace('return 200 "root"', 'return 301 https://app.test/'))
    assert "D5" in _classes(cmp)


def test_d6_precedence_reorder_is_not_reported_as_a_missing_location():
    """Both configs declare both locations; only the winner changed. Calling
    that D1 would send the reader looking for a location that is right there."""
    before = """
    http { server { listen 80; server_name app.test;
        location /files/ { return 200 "prefix"; }
        location ~ [.]php$ { return 403; }
    } }
    """
    after = before.replace("location /files/", "location ^~ /files/")
    cmp = _pair(before, after)
    assert "D6" in _classes(cmp)
    assert "D1" not in _classes(cmp)


#: A regex that can only ever be selected for paths under `/files/`, so
#: suppressing regex matching on that prefix makes it unreachable outright.
SCOPED_REGEX = """
http { server { listen 80; server_name app.test;
    location %s/files/ { return 200 "prefix"; }
    location ~ ^/files/.*[.]php$ { return 403; }
} }
"""


def test_adding_a_modifier_is_not_itself_a_divergence():
    """`^~` changes precedence, not which block runs. For a request with no
    regex competing for it, `/static/` and `^~ /static/` are byte-for-byte the
    same handling -- and a verification tool that reports that as a change is
    one nobody will keep running."""
    conf = """
    http { server { listen 80; server_name app.test;
        location %s/static/ { return 200 "s"; }
        location / { return 200 "root"; }
    } }
    """
    cmp = _pair(conf % "", conf % "^~ ")
    assert cmp.findings == [], [f.as_dict() for f in cmp.findings]


def test_the_same_change_still_surfaces_where_it_does_matter():
    """The counterpart to the test above: `^~` is invisible until a regex is
    competing, and then it is exactly a precedence reorder."""
    cmp = _pair(SCOPED_REGEX % "", SCOPED_REGEX % "^~ ")
    assert "D6" in _classes(cmp)


def test_d7_a_location_that_can_no_longer_be_selected():
    cmp = _pair(SCOPED_REGEX % "", SCOPED_REGEX % "^~ ")
    d7 = _find(cmp, "D7")[0]
    assert "[.]php$" in d7.scope and "app.test" in d7.scope
    assert d7.count > 0, "a reachability finding needs its blast radius"


def test_d8_a_location_that_starts_being_selected():
    cmp = _pair(SCOPED_REGEX % "^~ ", SCOPED_REGEX % "")
    d8 = _find(cmp, "D8")[0]
    assert "[.]php$" in d8.scope
    assert d8.count > 0


def test_a_location_no_probe_ever_reached_is_not_called_unreachable():
    """D7 is a claim that traffic moved. Without a probe that reached it, the
    evidence is absent -- that is a coverage gap, and it is reported as one."""
    conf = SCOPED_REGEX % ""
    cmp = _pair(conf, conf, limit=1)
    assert not [f for f in cmp.findings if f.cls in ("D7", "D8")]


def test_d9_dropped_response_header():
    before = BASE.replace("proxy_pass http://api/;",
                          'proxy_pass http://api/; add_header X-Cache "hit";')
    cmp = _pair(before, BASE)
    finding = _find(cmp, "D9")[0]
    assert "X-Cache" in finding.before and finding.after == "(none)"


def test_d10_one_inherited_edit_is_one_finding():
    """`client_max_body_size` at http scope is inherited by every location. One
    edit must produce one finding, not one per location -- noise is what gets a
    CI gate switched off."""
    before = BASE.replace("http {", "http {\n    client_max_body_size 50m;")
    after = before.replace("50m", "10m")
    cmp = _pair(before, after)
    d10 = _find(cmp, "D10")
    assert len(d10) == 1, [f.as_dict() for f in d10]
    assert d10[0].before == "client_max_body_size 50m"
    assert d10[0].after == "client_max_body_size 10m"


def test_d11_tls_change_reports_only_the_directive_that_moved():
    before = BASE.replace("listen 80;", "listen 443 ssl;\n        "
                          "ssl_certificate /etc/ssl/a.crt;\n        "
                          "ssl_protocols TLSv1.2 TLSv1.3;")
    after = before.replace("TLSv1.2 TLSv1.3", "TLSv1.3")
    cmp = _pair(before, after)
    finding = _find(cmp, "D11")[0]
    assert finding.before == "ssl_protocols TLSv1.2 TLSv1.3"
    assert finding.after == "ssl_protocols TLSv1.3"
    assert "ssl_certificate" not in finding.before, "unchanged directives are noise"


def test_d11_covers_a_moved_server_binding():
    after = BASE.replace("server_name app.test;", "server_name other.test;")
    assert "D11" in _classes(_pair(BASE, after))


def test_d12_dropping_an_unsimulable_directive_is_critical():
    """The engine cannot evaluate `auth_request`, so its removal is a change of
    unknown size. Scoring that as equivalent is the one error a verification
    tool must not make."""
    before = BASE.replace("proxy_pass http://api/;",
                          "auth_request /_authz; proxy_pass http://api/;")
    cmp = _pair(before, BASE)
    finding = _find(cmp, "D12")[0]
    assert finding.severity == "Critical"
    assert "auth_request" in finding.before


# ---- honesty about what was not verified -----------------------------------

def test_unsimulable_regions_are_declared_not_guessed():
    conf = BASE.replace("proxy_pass http://api/;",
                        "auth_request /_authz; proxy_pass http://api/;")
    cmp = _pair(conf, conf)
    assert cmp.findings == [], "identical configs still diverge nowhere"
    assert cmp.unsimulable, "but the unverifiable region must still be declared"
    region = cmp.unsimulable[0]
    assert region.side == "both"
    assert "subrequest authorisation" in region.reasons
    assert "Not verified" in render_text(cmp, "a", "b")


def test_uncovered_match_edges_are_reported_as_uncovered():
    """A location no request reached is not evidence of equivalence, and the
    report has to say so rather than folding it into the pass."""
    conf = """
    http { server { listen 80; server_name app.test;
        location / { return 200 "root"; }
        location ~ "^/(?!never)x{99}$" { return 418; }
    } }
    """
    cmp = _pair(conf, conf)
    assert cmp.coverage.unreached, "this regex cannot be synthesised into a probe"
    assert cmp.coverage.percent < 100
    assert "not evidence of equivalence" in render_text(cmp, "a", "b")


def test_a_location_left_via_rewrite_last_still_counts_as_covered():
    """`rewrite ... last` hands the request on; both locations took part in
    routing it. Counting only the terminal one reports a fully exercised block
    as never reached."""
    conf = """
    http { server { listen 80; server_name app.test;
        location /old/ { rewrite ^/old/(.*)$ /new/$1 last; }
        location /new/ { return 200 "new"; }
    } }
    """
    cmp = _pair(conf, conf)
    unreached = {edge[1] for edge in cmp.coverage.unreached}
    assert "location /old/" not in unreached


# ---- the gate --------------------------------------------------------------

@pytest.mark.parametrize("gate,expected", [
    ("none", 0), ("critical", 1), ("high", 1), ("medium", 1), ("low", 1),
])
def test_gate_levels_decide_the_exit_code(gate, expected):
    cmp = _pair(BASE, BASE.replace("proxy_pass http://api/", "proxy_pass http://alt/"))
    assert cmp.exit_code(gate) == expected


def test_a_low_severity_change_alone_does_not_block_a_high_gate():
    before = BASE.replace("http {", "http {\n    client_max_body_size 50m;")
    after = before.replace("50m", "10m")
    cmp = _pair(before, after)
    assert _classes(cmp) == {"D10"}
    assert cmp.exit_code("high") == 0
    assert cmp.exit_code("low") == 1


# ---- machine surface -------------------------------------------------------

def test_json_report_is_a_stable_documented_shape():
    cmp = _pair(BASE, BASE.replace("proxy_pass http://api/", "proxy_pass http://alt/"))
    payload = json.loads(render_json(cmp, "old.conf", "new.conf", gate="critical"))
    assert payload["schema"] == "trafficlight.comparison/1"
    assert payload["before"] == "old.conf" and payload["after"] == "new.conf"
    assert payload["verdict"] == "divergent"
    assert payload["exit_code"] == 1
    assert payload["coverage"]["percent"] > 0
    finding = payload["findings"][0]
    assert set(finding) >= {"class", "name", "severity", "scope", "before", "after",
                            "requests_affected", "witnesses"}
    witness = finding["witnesses"][0]
    assert set(witness) == {"method", "path", "host", "port"}


def test_json_reports_equivalence_over_a_corpus_not_equivalence():
    payload = json.loads(render_json(_pair(BASE, BASE), "a", "b"))
    assert payload["verdict"] == "equivalent-over-corpus"
    assert payload["requests"] == payload["identical"] > 0


# ---- fragments -------------------------------------------------------------

def test_a_fragment_is_wrapped_and_the_wrapping_is_disclosed(tmp_path):
    """A `conf.d/site.conf` is not a standalone config. Refusing it would
    reject most real input; wrapping it silently would attribute behaviour to a
    configuration that does not exist as written."""
    from routesim.cli_core import main

    fragment = 'server { listen 80; server_name f.test; location / { return 200 "a"; } }'
    a = tmp_path / "a.conf"
    b = tmp_path / "b.conf"
    a.write_text(fragment)
    b.write_text(fragment.replace('"a"', '"b"'))

    assert main(["equiv", str(a), str(b), "--gate", "critical"]) == 1


def test_the_disclosure_names_what_was_invented():
    from routesim.config import wrap_fragment
    from routesim.config.fragment import SYNTHETIC

    wrapped, context = wrap_fragment(
        'server { listen 80; location / { return 200 "x"; } }')
    assert context == "http"
    assert "http {" in wrapped
    assert SYNTHETIC[context]


def test_a_complete_config_is_never_wrapped():
    """Wrapping one would bury a real `server_name` under a synthetic one."""
    from routesim.config import wrap_fragment

    _, context = wrap_fragment(BASE)
    assert context == "none"


def test_the_report_says_the_verdict_describes_the_wrapped_config():
    cmp = _pair(BASE, BASE)
    cmp.synthesised = {"before": "server"}
    text = render_text(cmp, "frag.conf", "b.conf")
    assert "frag.conf is a fragment" in text
    assert "not the file as deployed" in text
    assert "server_name fragment.test" in text


# ---- corpus ----------------------------------------------------------------

def test_the_corpus_is_the_union_of_both_configs():
    """A location that exists only in the new config still has to be probed
    against the old one, or its arrival looks like nothing happened."""
    after = BASE.replace("location / {", 'location /brand-new/ { return 200 "n"; }\n        location / {')
    probes = build_corpus([load_string(BASE), load_string(after)])
    assert any(p.path.startswith("/brand-new/") for p in probes)


def test_the_corpus_probes_the_boundaries_that_bite():
    probes = {p.path for p in build_corpus([load_string(BASE)])}
    assert "/api//probe" in probes            # merged slashes
    assert "/api/../probe" in probes          # traversal out of the prefix
    assert "/apix" in probes                  # segment vs string prefix
    assert "/api" in probes                   # slashless: auto_redirect


def test_named_locations_are_not_counted_as_match_edges():
    """A named location is reachable only by internal redirect, so counting it
    as an unreached edge would depress coverage for a fully exercised config."""
    conf = """
    http { server { listen 80; server_name app.test;
        location / { try_files $uri @fallback; }
        location @fallback { return 200 "fb"; }
    } }
    """
    labels = {edge[1] for edge in match_edges(load_string(conf))}
    assert "location @fallback" not in labels


def test_a_tls_listener_gets_https_probes():
    """The scheme does not change routing, but it is printed in every redirect
    target -- and `http://` against a TLS-only site makes a report attached to
    a change record look wrong."""
    conf = BASE.replace("listen 80;", "listen 443 ssl;")
    probes = build_corpus([load_string(conf)])
    assert probes and all(p.scheme == "https" for p in probes)
    assert "--https" in probes[0].to_spec()


def test_the_scheme_is_pooled_so_it_never_diverges_on_its_own():
    """Derived per side, a config that adds TLS would make every redirect
    target differ for a reason unrelated to the change under review."""
    plain = BASE
    secure = BASE.replace("listen 80;", "listen 443 ssl;")
    probes = build_corpus([load_string(plain), load_string(secure)])
    by_port = {p.port: p.scheme for p in probes}
    assert by_port[443] == "https"


def test_an_inherited_scalar_is_overridden_but_a_repeatable_one_accumulates():
    conf = """
    http { limit_req_zone $binary_remote_addr zone=z:1m rate=1r/s;
      client_max_body_size 50m;
      server { listen 80; server_name app.test;
        limit_req zone=z;
        location /x/ { client_max_body_size 5m; limit_req zone=z burst=9; return 200 "x"; }
    } }
    """
    from routesim.equiv.behaviour import behaviour
    from routesim import parse_request
    b = behaviour(load_string(conf), parse_request("GET /x/1 -H Host:app.test"))
    tuning = dict(b.tuning)
    assert tuning["client_max_body_size"] == "5m", "innermost scope wins"
    assert len([k for k, _ in b.tuning if k == "limit_req"]) == 2, "both survive"


def test_no_routing_surface_is_not_full_coverage():
    """Two configs with nothing to route agree about everything. Reporting that
    as "100% coverage, no divergences" would be the most reassuring possible
    way to say nothing was checked."""
    empty = "http { }"      # no server blocks: nothing declares a route
    cmp = _pair(empty, empty)
    assert cmp.findings == []
    assert not cmp.coverage.measured
    assert cmp.coverage.percent == 0.0
    text = render_text(cmp, "a", "b")
    assert "no routing surface to cover" in text
    assert "no divergences across" not in text


def test_a_server_with_no_locations_still_has_a_surface():
    """The counterpart: the server root *is* a match edge -- requests land
    there and are served. One edge, fully exercised, is a real 100%."""
    conf = "http { server { listen 80; server_name app.test; } }"
    cmp = _pair(conf, conf)
    assert cmp.coverage.measured
    assert cmp.coverage.percent == 100.0


def test_the_corpus_limit_is_reported_when_it_bites():
    cmp = _pair(BASE, BASE, limit=5)
    assert cmp.total == 5
    assert cmp.truncated
    assert "coverage is a floor" in render_text(cmp, "a", "b")


def test_dropping_access_control_is_not_equivalence():
    """A migration that drops `deny all` opens a route to the internet while
    every location, upstream and URI stays identical. The engine has no client
    address to evaluate the rule against, so it must declare the change rather
    than score it as equivalent."""
    before = BASE.replace("location /api/ {",
                          "location /api/ { allow 10.0.0.0/8; deny all;")
    cmp = _pair(before, BASE)
    finding = _find(cmp, "D12")[0]
    assert finding.severity == "Critical"
    assert "access control" in finding.before

    same = _pair(before, before)
    assert same.findings == []
    assert any("access control" in r for u in same.unsimulable for r in u.reasons)


def test_auth_basic_off_makes_a_location_verifiable_again():
    """`auth_basic off;` in a location genuinely removes the challenge that the
    server declared. Treating the location as unverifiable because an *outer*
    scope mentions the directive would decline to check routes that are
    perfectly checkable -- and its user-file, inherited from the same server,
    means nothing once the switch is off."""
    conf = """
    http { server { listen 80; server_name app.test;
        auth_basic "Private";
        auth_basic_user_file /etc/htpasswd;
        location /open/ { auth_basic off; proxy_pass http://api/; }
        location /shut/ { proxy_pass http://api/; }
    } }
    """
    cmp = _pair(conf, conf)
    shut = [u for u in cmp.unsimulable if "/shut/" in (u.label or "")]
    opened = [u for u in cmp.unsimulable if "/open/" in (u.label or "")]
    assert shut, "a location under auth_basic is not verifiable"
    assert not opened, "auth_basic off restores verifiability"


def test_dropping_basic_auth_is_critical():
    protected = """
    http { server { listen 80; server_name app.test;
        location /admin/ { auth_basic "Private"; auth_basic_user_file /etc/h;
                           proxy_pass http://api/; }
    } }
    """
    cmp = _pair(protected, protected.replace('auth_basic "Private";', "")
                                   .replace("auth_basic_user_file /etc/h;", ""))
    finding = _find(cmp, "D12")[0]
    assert finding.severity == "Critical"
    assert "basic authentication" in finding.before
