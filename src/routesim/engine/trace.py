# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Result types: the step-by-step trace and the terminal outcome.

The engine emits a :class:`Trace` -- an ordered list of :class:`Step` records
describing how the request was transformed -- ending in one :class:`Outcome`
that says where the request finally goes (an upstream, a redirect, a status, a
static file, or an error).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..config.model import Server
from .location import LocationMatch
from .server_select import ServerMatch


# ---- terminal outcomes -----------------------------------------------------


@dataclass
class Outcome:
    # "proxy" | "return" | "redirect" | "static" | "try_files" | "error"
    kind: str = ""
    summary: str = ""

    def as_dict(self) -> dict:
        return {"kind": self.kind, "summary": self.summary}


@dataclass
class ProxyOutcome(Outcome):
    upstream: str = ""            # upstream name or literal host
    target_uri: str = ""         # URI sent to the backend (post trailing-slash rules)
    target_url: str = ""         # full scheme://host + target_uri
    resolved_servers: list[str] = field(default_factory=list)
    kind: str = "proxy"

    def as_dict(self) -> dict:
        d = super().as_dict()
        d.update(
            upstream=self.upstream,
            target_uri=self.target_uri,
            target_url=self.target_url,
            resolved_servers=self.resolved_servers,
        )
        return d


@dataclass
class ReturnOutcome(Outcome):
    status: int = 0
    body: Optional[str] = None
    location_header: Optional[str] = None  # set for 3xx redirects
    kind: str = "return"

    def as_dict(self) -> dict:
        d = super().as_dict()
        d.update(status=self.status, body=self.body, location_header=self.location_header)
        return d


@dataclass
class TryFilesOutcome(Outcome):
    candidates: list[str] = field(default_factory=list)
    fallback_uri: Optional[str] = None
    fallback_code: Optional[int] = None
    kind: str = "try_files"

    def as_dict(self) -> dict:
        d = super().as_dict()
        d.update(
            candidates=self.candidates,
            fallback_uri=self.fallback_uri,
            fallback_code=self.fallback_code,
        )
        return d


@dataclass
class StaticOutcome(Outcome):
    root: str = ""
    resolved_path: str = ""
    kind: str = "static"

    def as_dict(self) -> dict:
        d = super().as_dict()
        d.update(root=self.root, resolved_path=self.resolved_path)
        return d


# ---- trace -----------------------------------------------------------------


@dataclass
class Step:
    phase: str          # "server-select" | "location" | "rewrite" | "if" | "content" ...
    detail: str
    uri_before: Optional[str] = None
    uri_after: Optional[str] = None

    def as_dict(self) -> dict:
        d = {"phase": self.phase, "detail": self.detail}
        if self.uri_before is not None and self.uri_before != self.uri_after:
            d["uri_before"] = self.uri_before
            d["uri_after"] = self.uri_after
        return d


@dataclass
class Trace:
    request_method: str
    request_uri: str
    request_host: str
    steps: list[Step] = field(default_factory=list)
    server: Optional[ServerMatch] = None
    location: Optional[LocationMatch] = None
    #: Every location the request entered, in order. Usually one, but a
    #: `rewrite ... last` restarts matching, and `location` alone then names
    #: only the last one -- so a caller asking "which locations took part in
    #: routing this request" (coverage measurement does) cannot use it.
    locations_visited: list = field(default_factory=list)
    outcome: Optional[Outcome] = None
    headers_added: dict[str, str] = field(default_factory=dict)
    #: the same with repeats and flags kept: ((name, "value always"), ...)
    header_list: list = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    #: $variable -> why its value was not determined, for each one that took
    #: part in routing this request
    unresolved: dict[str, str] = field(default_factory=dict)
    #: `if` and `rewrite` directives that matched (by id of their args) and
    #: `map` entries used; tells a caller which rules a request exercised
    rules_hit: set = field(default_factory=set)

    def add(self, phase: str, detail: str, uri_before=None, uri_after=None) -> None:
        self.steps.append(Step(phase, detail, uri_before, uri_after))

    def enter(self, match: LocationMatch) -> None:
        """Record a location as both the current one and part of the path."""
        self.location = match
        if match is not None and match.location is not None:
            self.locations_visited.append(match)

    @property
    def server_block(self) -> Optional[Server]:
        return self.server.server if self.server else None

    def as_dict(self) -> dict:
        return {
            "request": {
                "method": self.request_method,
                "uri": self.request_uri,
                "host": self.request_host,
            },
            "server": {
                "reason": self.server.reason if self.server else None,
                "line": self.server_block.line if self.server_block else None,
                "server_name": self.server_block.server_names if self.server_block else None,
            },
            "location": {
                "label": self.location.location.label
                if self.location and self.location.location
                else None,
                "rule": self.location.rule if self.location else None,
                "line": self.location.location.line
                if self.location and self.location.location
                else None,
            },
            "steps": [s.as_dict() for s in self.steps],
            "headers_added": self.headers_added,
            "outcome": self.outcome.as_dict() if self.outcome else None,
            "warnings": self.warnings,
            "unresolved_variables": self.unresolved,
        }
