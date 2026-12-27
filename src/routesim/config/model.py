# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Normalized internal model of the subset of nginx we simulate.

crossplane gives us a faithful JSON AST; this module turns the parts we care
about into small typed objects that the decision engine can walk quickly. We
deliberately keep the raw directive list on every block so the evaluator can
process directives *in source order* -- ordering is load-bearing for `rewrite`,
`if`, and `return`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# A crossplane directive node: {"directive": str, "args": [str], "line": int,
# "block": [ ...nested nodes... ]}. We pass these around as plain dicts.
Directive = dict


class LocationKind(Enum):
    """nginx location modifiers, ordered by matching priority family."""

    EXACT = "="            # `location = /path`
    PREFIX_PRIORITY = "^~"  # `location ^~ /path`  (prefix, suppresses regex)
    REGEX = "~"            # `location ~ \.php$`   (case-sensitive)
    REGEX_I = "~*"         # `location ~* \.php$`  (case-insensitive)
    PREFIX = ""            # `location /path`      (plain longest-prefix)
    NAMED = "@"            # `location @fallback`  (never matched by URI)

    @property
    def is_regex(self) -> bool:
        return self in (LocationKind.REGEX, LocationKind.REGEX_I)

    @property
    def is_named(self) -> bool:
        """Named locations are reachable only by internal redirect --
        `error_page ... @name` or a `try_files` fallback -- never by a request
        URI. Matching one against a URI is the bug this flag exists to make
        impossible."""
        return self is LocationKind.NAMED

    @property
    def is_prefix(self) -> bool:
        return self in (
            LocationKind.EXACT,
            LocationKind.PREFIX_PRIORITY,
            LocationKind.PREFIX,
        )


@dataclass
class Listen:
    """A single `listen` directive, normalized to address + port + flags."""

    address: str = "0.0.0.0"
    port: int = 80
    default_server: bool = False
    ssl: bool = False
    http2: bool = False
    raw: str = ""

    def accepts_port(self, port: int) -> bool:
        return self.port == port


@dataclass
class ErrorPage:
    """`error_page CODE... [=[STATUS]] TARGET;`

    Without `=` the original status is preserved and only the *body* comes from
    the target -- which is why a status-only differential comparison cannot see
    this directive at all. `=` alone takes the handler's status; `=STATUS`
    forces one.
    """
    codes: tuple = ()
    target: str = ""
    override: Optional[int] = None      # `=STATUS`
    use_handler_status: bool = False    # bare `=`

    def resolve_status(self, original: int, handler_status: Optional[int]) -> int:
        if self.override is not None:
            return self.override
        if self.use_handler_status and handler_status is not None:
            return handler_status
        return original


def parse_error_pages(directives: list) -> list[ErrorPage]:
    """Read every `error_page` in a directive list, in source order."""
    out = []
    for d in directives:
        if d.get("directive") != "error_page":
            continue
        args = [str(a) for a in d.get("args", [])]
        if len(args) < 2:
            continue
        target = args[-1]
        rest = args[:-1]
        override, use_handler = None, False
        if rest and rest[-1].startswith("="):
            marker = rest.pop()
            if marker == "=":
                use_handler = True
            else:
                try:
                    override = int(marker[1:])
                except ValueError:
                    continue
        codes = []
        for token in rest:
            try:
                codes.append(int(token))
            except ValueError:
                pass
        if codes:
            out.append(ErrorPage(tuple(codes), target, override, use_handler))
    return out


@dataclass
class Location:
    kind: LocationKind
    pattern: str
    directives: list[Directive] = field(default_factory=list)
    children: list["Location"] = field(default_factory=list)
    line: int = 0
    # Compiled regex for REGEX / REGEX_I locations (None for prefix kinds).
    regex: Optional[re.Pattern] = None

    def __post_init__(self) -> None:
        if self.kind.is_regex and self.regex is None:
            # nginx uses PCRE2; .pcre translates its syntax for Python's re.
            # Failures (PcreError) are surfaced by the loader.
            from .pcre import compile_pcre
            self.regex = compile_pcre(self.pattern, self.kind is LocationKind.REGEX_I)

    @property
    def label(self) -> str:
        mod = self.kind.value
        return f"location {mod} {self.pattern}".replace("  ", " ").strip()

    @property
    def has_upstream_handler(self) -> bool:
        """True if this location proxies to an upstream (proxy_pass & friends).

        nginx sets `auto_redirect` on such prefix locations, so requesting the
        slashless form (`/api` for `location /api/`) yields a 301 to add the
        slash. `return`/`alias`/static locations do not.
        """
        return any(
            d["directive"] in _UPSTREAM_HANDLERS for d in self.directives
        )


_UPSTREAM_HANDLERS = {
    "proxy_pass", "fastcgi_pass", "uwsgi_pass",
    "scgi_pass", "grpc_pass", "memcached_pass",
}


@dataclass
class Server:
    listens: list[Listen] = field(default_factory=list)
    server_names: list[str] = field(default_factory=list)
    locations: list[Location] = field(default_factory=list)
    directives: list[Directive] = field(default_factory=list)
    line: int = 0

    def listens_on(self, port: int) -> bool:
        return any(l.accepts_port(port) for l in self.listens)

    def is_default_for(self, port: int) -> bool:
        return any(l.default_server and l.accepts_port(port) for l in self.listens)


@dataclass
class UpstreamServer:
    address: str
    weight: int = 1
    down: bool = False
    backup: bool = False
    raw: str = ""


@dataclass
class Upstream:
    name: str
    servers: list[UpstreamServer] = field(default_factory=list)
    # load-balancing method directive if present (ip_hash, least_conn, hash ...)
    method: str = "round_robin"


@dataclass
class MapEntry:
    pattern: str
    value: str


@dataclass
class MapBlock:
    """`map $source $dest { ... }` -- computes a variable from another."""

    source: str          # e.g. "$http_host"
    variable: str        # e.g. "$backend"  (the var this map defines)
    default: Optional[str] = None
    hostnames: bool = False
    entries: list[MapEntry] = field(default_factory=list)


@dataclass
class GeoBlock:
    """`geo [$address] $variable { ... }` -- a variable set by client address.

    A simulated request has no client address, so the engine evaluates one
    client: the one outside every listed range. `values` holds everything the
    variable could be, so a result that is the same for all of them can be told
    from one that is not.
    """

    variable: str
    default: str = ""                 # nginx's own default is the empty string
    values: list[str] = field(default_factory=list)
    #: (network, value) as written, so an edited range can be told apart
    entries: list[tuple] = field(default_factory=list)


@dataclass
class Refusal:
    """One reason nginx would refuse to start with this config."""
    kind: str      # "duplicate-location" | "regex" | "return" | "listen" | ...
    line: int
    message: str

    def __str__(self) -> str:
        return f"line {self.line}: {self.message}"


@dataclass
class Config:
    servers: list[Server] = field(default_factory=list)
    upstreams: dict[str, Upstream] = field(default_factory=dict)
    maps: list[MapBlock] = field(default_factory=list)
    geos: list[GeoBlock] = field(default_factory=list)
    http_directives: list[Directive] = field(default_factory=list)
    #: `stream` and `mail` blocks: outside HTTP routing, kept to notice edits
    other_blocks: list[Directive] = field(default_factory=list)
    #: `include` targets that do not exist here, one entry per occurrence.
    missing_includes: list[str] = field(default_factory=list)
    # Non-fatal issues encountered while normalizing (e.g. a regex nginx accepts
    # but Python's `re` rejects). Surfaced by the CLI rather than raised.
    warnings: list[str] = field(default_factory=list)
    # Problems that make nginx itself refuse to load the config (``nginx -t``
    # fails). Predictions for such a config describe traffic that can never
    # flow, so the CLI stops on them; ``audit`` reports them as findings.
    refusals: list["Refusal"] = field(default_factory=list)

    def servers_on_port(self, port: int) -> list[Server]:
        return [s for s in self.servers if s.listens_on(port)]
