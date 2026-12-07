# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Location matching -- the precedence engine.

This is where most "shadowed route" incidents actually live, so the algorithm
is implemented to match nginx exactly:

1. If a ``location = /uri`` equals the path, take it and stop.
2. Find the *longest* matching prefix location (``^~`` and plain prefixes
   compete on length together). Remember it.
3. If that longest prefix used ``^~``, take it and skip regex entirely.
4. Otherwise try regex locations **in source order**; the first to match wins.
5. If no regex matched, fall back to the remembered longest prefix.

Nested locations are searched within the winning prefix location using the same
rules, which is how a nested regex can override a parent prefix.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from ..config.model import Location, LocationKind


class MatchRule:
    EXACT = "exact (=)"
    PREFIX_PRIORITY = "prefix ^~ (regex suppressed)"
    REGEX = "regex"
    PREFIX = "longest prefix"
    NONE = "no location matched"


@dataclass
class LocationMatch:
    location: Optional[Location]
    rule: str
    # Full chain from outermost to the winner (for nested locations).
    chain: list[Location] = field(default_factory=list)
    regex_captures: Optional[re.Match] = None
    # Prefix locations that also matched but lost on length -- fuel for `audit`.
    also_matched: list[Location] = field(default_factory=list)
    # Set when the path matched a proxy location's name minus its trailing slash
    # (`/api` for `location /api/`): nginx 301-redirects to add the slash.
    auto_redirect: bool = False

    @property
    def matched(self) -> bool:
        return self.location is not None


def match_location(locations: list[Location], path: str) -> LocationMatch:
    result = _match_level(locations, path)
    if result.location is None:
        return result

    # Recurse into nested locations of a winning prefix location.
    winner = result.location
    if winner.kind.is_prefix and winner.children:
        nested = match_location(winner.children, path)
        if nested.location is not None:
            return LocationMatch(
                location=nested.location,
                rule=nested.rule,
                chain=result.chain + nested.chain,
                regex_captures=nested.regex_captures,
                also_matched=result.also_matched,
            )
    return result


def find_named(locations: list[Location], name: str):
    """Look up `location @name`, including inside nested blocks.

    Named locations are reachable only by internal redirect, so this is the
    only way one is ever selected."""
    for loc in locations:
        if loc.kind.is_named and loc.pattern == name:
            return loc
        found = find_named(loc.children, name) if loc.children else None
        if found is not None:
            return found
    return None


class _LevelIndex:
    """Per-level lookup tables, so one match costs O(len(path)), not O(#locations).

    ``audit`` matches a probe for every location, so a linear scan made it
    quadratic: 4,000 locations took 13 s and 20,000 never finished. Patterns
    are looked up by every prefix of the path instead.
    """

    __slots__ = ("owner", "size", "exact", "prefix", "order", "regex")

    def __init__(self, locations: list[Location]) -> None:
        self.owner = locations
        self.size = len(locations)
        self.exact: dict[str, Location] = {}
        self.prefix: dict[str, Location] = {}
        self.order: dict[int, int] = {}
        self.regex: list[Location] = []
        for i, loc in enumerate(locations):
            self.order[id(loc)] = i
            if loc.kind is LocationKind.EXACT:
                self.exact.setdefault(loc.pattern, loc)       # first one wins
            elif loc.kind in (LocationKind.PREFIX, LocationKind.PREFIX_PRIORITY):
                self.prefix.setdefault(loc.pattern, loc)
            elif loc.kind.is_regex and loc.regex is not None:
                self.regex.append(loc)


_INDEX_CACHE: dict[int, _LevelIndex] = {}
_INDEX_CACHE_MAX = 512


def _index_for(locations: list[Location]) -> _LevelIndex:
    idx = _INDEX_CACHE.get(id(locations))
    if idx is None or idx.owner is not locations or idx.size != len(locations):
        if len(_INDEX_CACHE) >= _INDEX_CACHE_MAX:
            _INDEX_CACHE.clear()
        idx = _INDEX_CACHE[id(locations)] = _LevelIndex(locations)
    return idx


def _match_level(locations: list[Location], path: str) -> LocationMatch:
    # Named locations are never candidates for a URI match -- nginx reaches
    # them only through error_page / try_files fallback. They are simply never
    # put in the index.
    idx = _index_for(locations)

    # 1. Exact match short-circuits everything.
    loc = idx.exact.get(path)
    if loc is not None:
        return LocationMatch(location=loc, rule=MatchRule.EXACT, chain=[loc])

    # 2. Longest matching prefix (^~ and plain prefixes compete together).
    #    A proxy location `X/` also matches the slashless `X` (auto_redirect),
    #    but only as a *fallback*: its effective length is len(X)-1 and it loses
    #    ties to a direct location that matches the same path (e.g. a real
    #    `location /v1` beats auto_redirecting to `location /v1/`).
    prefix_matches = [idx.prefix[path[:n]] for n in range(len(path) + 1)
                      if path[:n] in idx.prefix]
    best_prefix: Optional[Location] = prefix_matches[-1] if prefix_matches else None
    best_autoredir = False
    if best_prefix is None or len(best_prefix.pattern) < len(path):
        slashed = idx.prefix.get(path + "/")
        if slashed is not None and slashed.has_upstream_handler:
            best_prefix, best_autoredir = slashed, True
    prefix_matches.sort(key=lambda l: idx.order[id(l)])

    also = [l for l in prefix_matches if l is not best_prefix]

    # 3. A ^~ winner suppresses regex evaluation.
    if best_prefix is not None and best_prefix.kind is LocationKind.PREFIX_PRIORITY:
        return LocationMatch(
            location=best_prefix,
            rule=MatchRule.PREFIX_PRIORITY,
            chain=[best_prefix],
            also_matched=also,
            auto_redirect=best_autoredir,
        )

    # 3b. An auto_redirect winner also short-circuits regex: nginx decides the
    #     trailing-slash 301 during the prefix search, before regex is tested.
    if best_prefix is not None and best_autoredir:
        return LocationMatch(
            location=best_prefix,
            rule=MatchRule.PREFIX,
            chain=[best_prefix],
            also_matched=also,
            auto_redirect=True,
        )

    # 4. Regex locations, in source order; first match wins.
    for loc in idx.regex:
        m = loc.regex.search(path)
        if m:
            return LocationMatch(
                location=loc,
                rule=MatchRule.REGEX,
                chain=[loc],
                regex_captures=m,
                also_matched=[best_prefix] if best_prefix else [],
            )

    # 5. Fall back to the longest prefix.
    if best_prefix is not None:
        return LocationMatch(
            location=best_prefix,
            rule=MatchRule.PREFIX,
            chain=[best_prefix],
            also_matched=also,
            auto_redirect=best_autoredir,
        )

    return LocationMatch(location=None, rule=MatchRule.NONE)
