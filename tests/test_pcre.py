# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""PCRE2 syntax, as nginx reads it.

Before routesim.config.pcre existed, every pattern went straight to Python's
``re``. ``(?<name>...)`` -- the named-capture form nginx's documentation uses --
raised there, so each location, server_name, map entry, ``if`` and rewrite
written that way was silently dropped. Every expectation below was checked
against nginx 1.28.3 with PCRE2 10.47.
"""

import pytest

from conftest import route
from routesim.config import load_string
from routesim.config.pcre import (
    PcreSyntaxError,
    PcreUnsupported,
    compile_pcre,
    translate,
)


# ---- the translator ---------------------------------------------------------

@pytest.mark.parametrize("pattern, subject, expected", [
    (r"^/api/(?<svc>[a-z]+)/", "/api/users/", {"svc": "users"}),
    (r"^/u/(?'id'\d+)$", "/u/42", {"id": "42"}),
    (r"^/(?P<x>\w+)$", "/abc", {"x": "abc"}),
])
def test_named_capture_forms(pattern, subject, expected):
    assert compile_pcre(pattern).search(subject).groupdict() == expected


@pytest.mark.parametrize("pattern, yes, no", [
    (r"^/\Qa.b\E$", "/a.b", "/axb"),                 # quoted literal
    (r"^/[[:alpha:]]+$", "/abc", "/ab1"),             # POSIX class
    (r"^/[[:digit:][:upper:]]+$", "/A1", "/a1"),
    (r"^/x\h", "/x ", "/xy"),                         # horizontal space
    (r"^/(?<w>ab)\k<w>$", "/abab", "/abba"),          # named back-reference
    (r"^/(?<w>ab)\k{w}$", "/abab", "/abba"),
    (r"^/(c)\g1$", "/cc", "/cd"),
    (r"^/(c)\g{1}$", "/cc", "/cd"),
    (r"^/\x{42}$", "/B", "/C"),
    (r"^/(?#comment)k$", "/k", "/x"),
    (r"^/[]a]$", "/]", "/b"),                         # ] first in a class
    (r"^/end\z", "/end", "/end\n"),
    (r"^/end\Z", "/end\n", "/endx"),
])
def test_pcre_only_syntax(pattern, yes, no):
    rx = compile_pcre(pattern)
    assert rx.search(yes)
    assert not rx.search(no)


def test_inline_option_applies_to_rest_of_group_and_later_alternatives():
    # PCRE: (?i) mid-pattern covers the rest of the enclosing group,
    # including alternatives after |. Python only has scoped flags.
    rx = compile_pcre("a(?i)b|c")
    assert [bool(rx.fullmatch(s)) for s in ("aB", "AB", "C")] == [True, False, True]
    rx = compile_pcre("(x(?i)y|z)w")
    assert [bool(rx.fullmatch(s)) for s in ("xYw", "xYW", "Zw")] == [True, False, True]
    assert compile_pcre("^/(?x) a b $").search("/ab")


def test_shorthand_classes_are_ascii_only():
    # nginx does not enable PCRE2_UCP, so \w and \d never match non-ASCII.
    assert not compile_pcre(r"^/\w+$").search("/ü")
    assert not compile_pcre(r"^/\d$").search("/١")   # Arabic-Indic one


@pytest.mark.parametrize("pattern", [
    "^(unclosed", "[z-a]", "*", "(?<n>x)(?<n>y)", "a)", "[abc", "a{3,1}",
])
def test_patterns_pcre_rejects_are_syntax_errors(pattern):
    with pytest.raises(PcreSyntaxError):
        compile_pcre(pattern)


@pytest.mark.parametrize("pattern", [
    r"(?R)", r"(?1)", r"\Ka", r"(*UTF)a", r"(?|a|b)", r"\p{L}",
])
def test_valid_pcre_python_cannot_express_is_unsupported(pattern):
    with pytest.raises(PcreUnsupported):
        compile_pcre(pattern)


def test_escapes_inside_classes_stay_inside():
    assert translate(r"[\h]") == r"[ \t]"
    assert translate(r"[(?<x>)]") == r"[(?<x>)]"


# ---- every place nginx compiles a regex ---------------------------------------

def test_location_with_named_capture_is_selected():
    conf = """
    http { server { listen 80;
      location ~ ^/api/(?<svc>[a-z]+)/ { return 200 "svc=$svc"; }
      location / { return 404; }
    } }"""
    assert route(conf, "GET /api/users/").outcome.body == "svc=users"


def test_server_name_with_named_capture():
    conf = """
    http {
      server { listen 80 default_server; return 404; }
      server { listen 80; server_name ~^(?<sub>[a-z]+)\\.example\\.com$;
               location / { return 200 "sub=$sub"; } }
    }"""
    assert route(conf, "GET / -H Host:shop.example.com").outcome.body == "sub=shop"


def test_map_entry_with_named_capture():
    conf = """
    http {
      map $http_host $tenant { default none; ~^(?<t>\\w+)\\.app $t; }
      server { listen 80; location / { return 200 "t=$tenant"; } }
    }"""
    assert route(conf, "GET / -H Host:acme.app.example.com").outcome.body == "t=acme"


def test_if_and_rewrite_with_named_capture():
    conf = """
    http { server { listen 80;
      location /old/ { rewrite ^/old/(?<rest>.*)$ /new/$rest last; }
      location /new/ { if ($uri ~ ^/new/(?<leaf>[^/]+)$) { return 200 "leaf=$leaf"; }
                       return 404; }
    } }"""
    assert route(conf, "GET /old/page").outcome.body == "leaf=page"


def test_named_capture_survives_a_later_unrelated_match():
    # nginx stores a named capture in a variable of that name; a later regex
    # that does not define it leaves it alone. Found in a harvested config.
    conf = """
    http { server { listen 80; server_name a;
      location ~ ^/web(?<file>.+) {
        if ($host ~* (a)) { }
        return 200 "file=$file one=$1";
      }
    } }"""
    assert route(conf, "GET /weba -H Host:a").outcome.body == "file=a one=a"


def test_set_and_named_capture_write_the_same_variable_in_order():
    conf = """
    http { server { listen 80;
      location ~ ^/k/(?<f>[a-z]+) {
        set $f override;
        if ($uri ~ ^/k/(?<f>[a-z])) { }
        return 200 "f=$f";
      }
    } }"""
    assert route(conf, "GET /k/xyz").outcome.body == "f=x"


def test_invalid_location_regex_is_a_refusal_not_a_silent_skip():
    cfg = load_string("""
    http { server { listen 80; location ~ ^(unclosed { return 200; } } }""")
    assert [r.kind for r in cfg.refusals] == ["regex"]
    assert "pcre2_compile" in cfg.refusals[0].message


# ---- map values that use the captures of their own regex ---------------------

MAP_CONF = r"""
http {
  map $http_host $tenant {
    default      "d-$uri";
    ~^(?<t>\w+)\.app  "$t-v";
    ~^(\d+)\.num      n$1;
    exact.host   "e:$request_method";
  }
  server { listen 80 default_server; server_name _;
    location ~ ^/(z+)$ { return 200 "[$tenant|$1|$t]"; }
    location ~ ^/(y+)$ { return 200 "[$1|$tenant|$1]"; }
    location / { return 200 "[$tenant]"; }
  }
}"""


@pytest.mark.parametrize("host, path, body", [
    ("acme.app.x", "/q", "[acme-v]"),           # named capture in the value
    ("42.num", "/q", "[n42]"),                  # numbered capture in the value
    ("exact.host", "/q", "[e:GET]"),            # variables in a plain value
    ("zz", "/q", "[d-/q]"),                     # ... and in the default
    # Looking the map up runs its regex, which replaces $1 from then on:
    ("acme.app.x", "/zz", "[acme-v|acme|acme]"),
    ("42.num", "/zz", "[n42|42|]"),
    # nginx sizes the buffer in a first pass, when $1 was still "yy", then
    # copies after the map ran. The copy is cut to the first pass's length.
    # It writes past what it allocated to get there: nginx usually answers
    # this, but has also been seen answering 500. A config relying on it is
    # broken either way; this pins the usual answer.
    ("acme.app.x", "/yy", "[acme|acme-v|acm"),
])
def test_map_value_captures_match_nginx(host, path, body):
    assert route(MAP_CONF, f"GET {path} -H Host:{host}").outcome.body == body


def test_map_is_evaluated_once_per_request():
    conf = """http {
      map $sv $m { default D; a A; b B; }
      server { listen 80; location / {
        set $sv a; set $r $m; set $sv b; return 200 "[$r $m]"; } } }"""
    assert route(conf, "GET /q").outcome.body == "[A A]"
