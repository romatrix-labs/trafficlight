# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Routing rules that are not locations: `if`, `rewrite` and `map` entries.

Match-edge coverage counts locations, and a corpus built from locations alone
never requests a path that only a server-level `rewrite` or a `map` mentions.
Such an edit used to be reported as "no divergences" at 100% coverage. So the
corpus aims requests at these rules, and a rule that was edited but that no
request satisfied is declared rather than counted as agreement.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..audit.sampler import synthesize_all
from ..config.model import Config
from .behaviour import _server_key, location_id

_URI_VARS = ("$uri", "$document_uri", "$request_uri")
_URI_RE = re.compile(r"\$(?:\{(?:uri|document_uri|request_uri)\}"
                     r"|(?:uri|document_uri|request_uri)(?![A-Za-z0-9_]))")


#: Not worth naming for a location that requests only pass through: rewrite
#: rules, which are compared one by one (see `Rule`), and logging.
_SEEN_IN_PASSING = frozenset({
    "rewrite", "if", "break",
    "access_log", "error_log", "log_not_found", "log_subrequest", "rewrite_log"})


@dataclass(frozen=True)
class Rule:
    key: tuple          # what the rule does and where; line numbers excluded
    hit: object         # what the engine records in Trace.rules_hit for it
    edge: tuple         # (server, location_id) it belongs to
    label: str
    group: str = ""     # the map an entry belongs to; reported together
    paths: tuple = ()   # request paths that should satisfy it


def rules(config: Config) -> list:
    out: list = []
    for mp in config.maps:
        name = f"map {mp.source} {mp.variable}"
        base = ("map", mp.source, mp.variable, mp.hostnames)
        for entry in mp.entries:
            out.append(Rule(base + (entry.pattern, entry.value),
                            ("map", mp.variable, entry.pattern), ("http", ""),
                            entry.pattern, group=name,
                            paths=_map_paths(mp.source, entry.pattern)))
        if mp.default is not None:
            out.append(Rule(base + ("default", mp.default),
                            ("map", mp.variable, None), ("http", ""),
                            "default", group=name))
    for geo in config.geos:
        for network, value in geo.entries:
            if network not in ("default", "0.0.0.0/0"):     # those are evaluated
                out.append(Rule(("geo", geo.variable, network, value), None,
                                ("http", ""), network, group=f"geo {geo.variable}"))
    for node in config.other_blocks:
        out.append(Rule(("block", _sig(node)), None, ("main", ""),
                        node["directive"] + " { ... }"))
    for server in config.servers:
        key = _server_key(server, config)
        _walk(server.directives, (key, ""), out)
        pending = list(server.locations)
        while pending:
            loc = pending.pop()
            _walk(loc.directives, (key, location_id(loc)), out)
            pending.extend(loc.children)
    return out


def _walk(nodes, edge: tuple, out: list) -> None:
    for node in nodes:
        name, args = node.get("directive"), node.get("args", [])
        if name == "rewrite" and args:
            out.append(Rule((edge, _sig(node)), id(args), edge,
                            "rewrite " + " ".join(args),
                            paths=tuple(_as_paths(synthesize_all(args[0])))))
        elif name == "if":
            out.append(Rule((edge, _sig(node)), id(args), edge,
                            f"if ({' '.join(args)})", paths=_if_paths(args)))
            _walk(node.get("block", []) or [], edge, out)


def _sig(node) -> tuple:
    return (node.get("directive"), tuple(node.get("args", [])),
            tuple(_sig(c) for c in node.get("block", []) or []))


def _as_paths(samples) -> list:
    return [s for s in samples if s.startswith("/")]


def _if_paths(args: list) -> tuple:
    if len(args) < 3 or args[0] not in _URI_VARS:
        return ()
    value = " ".join(args[2:])
    if args[1] in ("=", "!="):
        return tuple(_as_paths([value]))
    return tuple(_as_paths(synthesize_all(value)))


def _map_paths(source: str, pattern: str) -> tuple:
    if not _URI_RE.search(source):
        return ()
    pattern = pattern.strip('"')
    samples = (synthesize_all(pattern.lstrip("~*")) if pattern.startswith("~")
               else [pattern])
    if _URI_RE.fullmatch(source):
        return tuple(_as_paths(samples))
    # A composite source such as "$office:$uri": the path starts at the first
    # slash of whatever the pattern matches.
    return tuple(s[s.index("/"):] for s in samples if "/" in s)


def changed_locations(before: Config, after: Config) -> tuple:
    """Location blocks edited or present on one side only, nested and named
    ones included: ([(edge, label, extra), ...] before, the same for after).

    `extra` names the directives, other than rewrite rules, that the same block
    on the other side does not have; empty when there is no such block.
    """
    def collect(config: Config, blocks: dict) -> dict:
        found: dict = {}
        for server in config.servers:
            key = _server_key(server, config)
            pending = [((), loc) for loc in server.locations]
            while pending:
                above, loc = pending.pop()
                path = above + (location_id(loc),)
                sig = (loc.kind.value, tuple(_sig(d) for d in loc.directives))
                found[(key, path, sig)] = ((key, location_id(loc)), loc.label)
                blocks[(key, path)] = [s for s in sig[1] if s[0] not in _SEEN_IN_PASSING]
                pending.extend((path, child) for child in loc.children)
        return found

    blocks_b: dict = {}
    blocks_a: dict = {}
    b, a = collect(before, blocks_b), collect(after, blocks_a)

    def extra(where: tuple, mine: dict, theirs: dict) -> tuple:
        if where not in theirs:
            return ()
        return tuple(dict.fromkeys(
            s[0] for s in mine[where] if s not in theirs[where]))

    return ([(*v, extra(k[:2], blocks_b, blocks_a)) for k, v in b.items() if k not in a],
            [(*v, extra(k[:2], blocks_a, blocks_b)) for k, v in a.items() if k not in b])


def changed_rules(before: Config, after: Config) -> tuple:
    """Rules present on one side only, as (only before, only after)."""
    b, a = rules(before), rules(after)
    keys_b, keys_a = {r.key for r in b}, {r.key for r in a}
    return ([r for r in b if r.key not in keys_a],
            [r for r in a if r.key not in keys_b])


def rule_paths(found: list) -> list:
    return list(dict.fromkeys(p for r in found for p in r.paths))
