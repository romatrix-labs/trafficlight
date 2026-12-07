# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Static audit for shadowed / unreachable routes.

The technique is *empirical*: we synthesize representative request paths and run
them through the very same matching engine `routesim explain` uses, then report
where a location loses traffic it looks like it should own. Because the findings
come from the real semantics (not a re-implementation), they mean exactly what
`explain` would show for those paths.

Findings:

* ``duplicate``      -- identical modifier+pattern declared twice.
* ``unreachable``    -- a location that wins none of its own representative paths.
* ``regex-shadow``   -- a plain-prefix location whose subtree is partly captured
                        by an earlier-priority regex (the classic ``.php`` leak).
* ``server-return``  -- a server-level unconditional ``return`` making every
                        location in the block dead.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..config.model import Config, Location, LocationKind, Server
from ..engine.location import _index_for, match_location
from .sampler import synthesize


@dataclass
class Finding:
    kind: str
    severity: str          # "error" | "warning" | "info"
    server_line: int
    location: str
    message: str
    example_path: str = ""
    shadowed_by: str = ""

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "server_line": self.server_line,
            "location": self.location,
            "message": self.message,
            "example_path": self.example_path,
            "shadowed_by": self.shadowed_by,
        }


def audit_config(config: Config) -> list[Finding]:
    findings: list[Finding] = []
    # Reasons nginx would not start come first: nothing else matters until
    # they are fixed. Duplicate locations are reported per server below.
    for r in getattr(config, "refusals", []):
        if r.kind != "duplicate-location":
            findings.append(Finding(
                kind="nginx-refuses", severity="error", server_line=r.line,
                location=f"line {r.line}", message=f"nginx will not start: {r.message}",
            ))
    for server in config.servers:
        findings.extend(_audit_server(server))
    return findings


def _audit_server(server: Server) -> list[Finding]:
    findings: list[Finding] = []
    locations = server.locations

    # 0. server-level unconditional return kills everything below it.
    for node in server.directives:
        if node["directive"] == "return":
            findings.append(Finding(
                kind="server-return", severity="warning", server_line=server.line,
                location="(server block)",
                message=f"server-level `return {' '.join(node.get('args', []))}` "
                        "makes all locations in this server unreachable",
            ))
            return findings

    # 1. duplicate locations (same modifier + pattern). The later block is dead;
    #    we skip it during probing so it doesn't generate confusing follow-ups.
    seen: dict[tuple, Location] = {}
    dead: set[int] = set()
    for loc in locations:
        # nginx keeps plain-prefix and ^~ locations in one tree, so
        # `location ^~ /x` and `location /x` collide just like two `/x`.
        kind = LocationKind.PREFIX if loc.kind is LocationKind.PREFIX_PRIORITY else loc.kind
        key = (kind, loc.pattern)
        if key in seen:
            dead.add(id(loc))
            fatal = not loc.kind.is_regex and loc.kind is not LocationKind.NAMED
            findings.append(Finding(
                kind="duplicate", severity="error", server_line=server.line,
                location=loc.label,
                message=(f"duplicate of the location at line {seen[key].line}; "
                         + ("nginx will not start (\"duplicate location\")" if fatal
                            else "the later block is dead")),
            ))
        else:
            seen[key] = loc

    # 2. reachability + regex-shadow via probing.
    for loc in locations:
        if id(loc) in dead:
            continue
        findings.extend(_probe_location(loc, locations, server.line))

    return findings


def _probe_location(loc: Location, all_locs: list[Location], server_line: int) -> list[Finding]:
    findings: list[Finding] = []
    ideals = _ideal_paths(loc)
    if not ideals:
        return findings

    won_any = False
    for path in ideals:
        winner = match_location(all_locs, path).location
        if winner is loc:
            won_any = True
        elif winner is not None and loc.kind is LocationKind.EXACT:
            # exact should always win its own path; if not, it's a duplicate we
            # already flagged -- skip.
            won_any = True

    if not won_any:
        # Everything this location could match is taken by something else.
        example = ideals[0]
        winner = match_location(all_locs, example).location
        findings.append(Finding(
            kind="unreachable", severity="warning", server_line=server_line,
            location=loc.label,
            message="never selected for any representative path; "
                    f"e.g. {example!r} is handled by "
                    f"{winner.label if winner else 'no location'}",
            example_path=example,
            shadowed_by=winner.label if winner else "",
        ))

    # regex-shadow: a plain prefix whose subtree leaks into an earlier regex.
    # The root `/` is *expected* to share its space with regex handlers (that's
    # the whole point of a catch-all), so we don't flag it.
    if loc.kind is LocationKind.PREFIX and loc.pattern != "/":
        # the level index already holds just the compiled regexes, in order;
        # scanning all_locs here made audit quadratic in the location count.
        for other in _index_for(all_locs).regex:
            probe = _leak_path(loc.pattern, other)
            if probe is None:
                continue
            winner = match_location(all_locs, probe).location
            if winner is other:
                findings.append(Finding(
                    kind="regex-shadow", severity="warning", server_line=server_line,
                    location=loc.label,
                    message=f"paths under {loc.pattern!r} matching {other.label} are "
                            f"handled by the regex, not this prefix "
                            f"(use `^~ {loc.pattern}` to suppress regex matching)",
                    example_path=probe,
                    shadowed_by=other.label,
                ))
                break
    return findings


def _ideal_paths(loc: Location) -> list[str]:
    if loc.kind is LocationKind.EXACT:
        return [loc.pattern]
    if loc.kind.is_prefix:
        base = loc.pattern
        out = [base]
        if not base.endswith("/"):
            out.append(base + "/x")
        out.append(base.rstrip("/") + "/probe")
        return out
    if loc.kind.is_regex:
        s = synthesize(loc.pattern)
        if not s:
            return []
        # A synthesized suffix like ".php" is not a valid request target; make
        # it an absolute path so real nginx accepts it (and routing agrees).
        if not s.startswith("/"):
            s = "/probe" + s if s.startswith(".") else "/" + s
        return [s]
    return []


def _leak_path(prefix: str, regex_loc: Location) -> str | None:
    """A path under `prefix` that also matches the regex location, or None."""
    synthesized = synthesize(regex_loc.pattern)
    if synthesized is None:
        return None
    suffix = synthesized.lstrip("/")
    base = prefix.rstrip("/")
    # Prefer a realistic leaf name (e.g. `/uploads/probe.php`) over `/uploads/.php`.
    candidates = [
        base + "/probe" + suffix if suffix.startswith(".") else base + "/" + suffix,
        base + "/" + suffix,
        prefix + suffix,
        suffix,
        # A regex that spells out the whole path (`^/blog/(\d+)$`) synthesizes a
        # path that is already under the prefix; prepending the prefix again
        # (`/blog/blog/1`) can never match it, so such shadows went unreported.
        synthesized,
    ]
    for candidate in candidates:
        if regex_loc.regex.search(candidate) and candidate.startswith(prefix):
            return candidate
    return None
