# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Variable resolution: built-ins, `set`, regex captures, and `map` blocks.

This is intentionally a *pragmatic* subset. It covers the variables that show up
in routing decisions (`$uri`, `$host`, `$http_*`, `$arg_*`, `$scheme`, numbered
and named captures) and evaluates `map` blocks -- enough to resolve the common
`proxy_pass http://$backend;` + `map` pattern that routes traffic dynamically.
"""

from __future__ import annotations

import re
from typing import Optional

from ..config.pcre import PcreError, compile_pcre
from ..config.model import Config, MapBlock
from .request import Request

_VAR_RE = re.compile(r"\$(\{)?(?P<name>[A-Za-z0-9_]+)(?(1)\})")


class Variables:
    def __init__(self, config: Config, request: Request):
        self.config = config
        self.request = request
        self.assigned: dict[str, str] = {}      # from `set`
        self.captures: dict[str, str] = {}       # $1.. and named, from last regex
        self.server_name: str = ""
        # $uri is the *normalized* path; $request_uri is the *original* raw URI.
        # The engine sets this once it has both.
        self.request_uri_override: Optional[str] = None
        self._map_by_var = {m.variable.lstrip("$"): m for m in config.maps}
        self._resolving: set[str] = set()
        self._map_cache: dict[str, str] = {}

    # ---- capture management ------------------------------------------------

    def set_captures(self, match: Optional[re.Match]) -> None:
        """Record a successful regex match.

        Numbered captures ($1..) belong to the last match and are replaced
        wholesale. Named captures are different: nginx stores each one in an
        ordinary variable of that name, so it survives later matches that do
        not define it and is overwritten by `set` (or vice versa) in order.
        Measured on real nginx: `location ~ ^/web(?<f>.+)` followed by an
        unrelated `if ($host ~* ...)` still has $f."""
        if match is None:
            return
        self.captures = {}
        for i, grp in enumerate(match.groups(), start=1):
            self.captures[str(i)] = grp or ""
        for name, val in (match.groupdict() or {}).items():
            self.assigned[name] = val or ""

    def set(self, name: str, value: str) -> None:
        self.assigned[name.lstrip("$")] = value

    # ---- resolution --------------------------------------------------------

    def expand(self, template: str) -> str:
        """Substitute $vars in a string (used for return bodies, proxy_pass, ...).

        nginx evaluates a string with variables in two passes: one that fetches
        every variable to add up the length, then one that copies the values
        into a buffer of that length. When fetching a variable has a side
        effect -- a `map` whose regex entry matched replaces $1.. -- the two
        passes see different captures, and the copy is cut to the first
        pass's length. Measured: `return 200 "[$1|$tenant|$1]"` on /yy, with
        $tenant mapped by a regex that captures "acme", answers
        `[acme|acme-v|acm`. Both passes are reproduced here.
        """
        if "$" not in template:
            return template
        length = len(_VAR_RE.sub(lambda m: self.get(m.group("name")), template))
        value = _VAR_RE.sub(lambda m: self.get(m.group("name")), template)
        return value[:length]

    def get(self, name: str) -> str:
        name = name.lstrip("$")
        if name in self._resolving:
            return ""  # break map/var cycles
        # `set` wins over built-ins in nginx's practical ordering for our subset.
        if name in self.assigned:
            return self.assigned[name]
        if name in self.captures:
            return self.captures[name]
        builtin = self._builtin(name)
        if builtin is not None:
            return builtin
        if name in self._map_by_var:
            return self._resolve_map(self._map_by_var[name])
        return ""

    def _builtin(self, name: str) -> Optional[str]:
        req = self.request
        if name == "uri" or name == "document_uri":
            return req.path
        if name == "request_uri":
            return self.request_uri_override if self.request_uri_override is not None else req.uri
        if name == "host":
            return req.host or self.server_name
        if name == "hostname":
            return "localhost"
        if name == "scheme":
            return req.scheme
        if name == "request_method":
            return req.method
        if name == "server_name":
            return self.server_name
        if name == "server_port":
            return str(req.port)
        if name in ("args", "query_string"):
            return req.query
        if name == "is_args":
            return "?" if req.query else ""
        if name == "request":
            return f"{req.method} {req.uri} HTTP/1.1"
        if name.startswith("http_"):
            header = name[len("http_"):].replace("_", "-")
            return req.header(header, "")
        if name.startswith("arg_"):
            key = name[len("arg_"):]
            return _query_arg(req.query, key)
        return None

    def _resolve_map(self, mp: MapBlock) -> str:
        name = mp.variable.lstrip("$")
        if name in self._map_cache:          # nginx caches it for the request
            return self._map_cache[name]
        self._resolving.add(name)
        try:
            source = self.expand(mp.source)
            value, match = _map_lookup(mp, source)
            # A matching regex entry sets captures as a side effect, exactly
            # like any other regex in nginx; the value may then use them.
            self.set_captures(match)
            result = self.expand(value)
        finally:
            self._resolving.discard(name)
        self._map_cache[name] = result
        return result


def _query_arg(query: str, key: str) -> str:
    for pair in query.split("&"):
        if not pair:
            continue
        k, _, v = pair.partition("=")
        if k == key:
            return v
    return ""


def _map_lookup(mp: MapBlock, source: str) -> tuple:
    """(value template, regex match or None) for `source`."""
    exact: dict[str, str] = {}
    regex_entries: list[tuple[re.Pattern, str]] = []
    for entry in mp.entries:
        pat = entry.pattern.strip('"')
        if pat.startswith("~*") or pat.startswith("~"):
            icase = pat.startswith("~*")
            body = pat[2:] if icase else pat[1:]
            try:
                regex_entries.append((compile_pcre(body, icase), entry.value.strip('"')))
            except PcreError:
                continue
        elif mp.hostnames and pat.startswith("*."):
            # hostnames mode: `*.example.com` matches sub.example.com
            suffix = pat[1:]
            regex_entries.append(
                (re.compile(re.escape(suffix) + "$"), entry.value.strip('"'))
            )
        else:
            exact[pat] = entry.value.strip('"')

    if source in exact:
        return exact[source], None
    for pattern, value in regex_entries:
        m = pattern.search(source)
        if m:
            return value, m
    return (mp.default or "").strip('"'), None
