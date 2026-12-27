# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Variable resolution: built-ins, `set`, regex captures, and `map` blocks.

This is intentionally a *pragmatic* subset. It covers the variables that show up
in routing decisions (`$uri`, `$host`, `$http_*`, `$arg_*`, `$scheme`, numbered
and named captures) and evaluates `map` blocks -- enough to resolve the common
`proxy_pass http://$backend;` + `map` pattern that routes traffic dynamically.
"""

from __future__ import annotations

import itertools
import re
from contextlib import contextmanager
from typing import Optional

from ..config.pcre import PcreError, compile_pcre
from ..config.model import Config, MapBlock
from .request import Request

_VAR_RE = re.compile(r"\$(\{)?(?P<name>[A-Za-z0-9_]+)(?(1)\})")


_NAMED_GROUP_RE = re.compile(r"\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>")

#: Most combinations of `geo` values tried when checking whether a `map` result
#: depends on them. Beyond this the result is reported as not verified.
_MAX_GEO_COMBINATIONS = 64


def _declared_names(config: Config) -> frozenset:
    """Variables the config itself creates with `set` or a named capture.

    nginx gives these an empty value until they are assigned, so reading one as
    empty is a prediction. Any other name the engine does not know is a gap.
    """
    cached = getattr(config, "_declared_names", None)
    if cached is not None:
        return cached
    names: set = set()

    def text(value) -> None:
        names.update(_NAMED_GROUP_RE.findall(str(value)))

    def directives(nodes) -> None:
        for node in nodes:
            args = node.get("args", [])
            if node.get("directive") == "set" and args:
                names.add(args[0].lstrip("$"))
            for arg in args:
                text(arg)
            directives(node.get("block", []) or [])

    pending = []
    for server in config.servers:
        for name in server.server_names:
            text(name)
        directives(server.directives)
        pending.extend(server.locations)
    while pending:
        location = pending.pop()
        text(location.pattern)
        directives(location.directives)
        pending.extend(location.children)
    for mp in config.maps:
        for entry in mp.entries:
            text(entry.pattern)
    config._declared_names = frozenset(names)
    return config._declared_names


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
        self._geo_by_var = {g.variable.lstrip("$"): g for g in config.geos}
        #: $name -> why its value could not be determined, for every such
        #: variable that took part in a routing decision so far. A value read
        #: only to build a header is kept out; see `isolated`.
        self.unresolved: dict[str, str] = {}
        #: the same, per variable computed from an undetermined one
        self._taint: dict[str, dict[str, str]] = {}
        self.rules_hit: set = set()          # shared with the Trace
        self._geo_trial: Optional[dict[str, str]] = None

    @contextmanager
    def isolated(self):
        """Collect unresolved names separately from the routing decision."""
        outer, self.unresolved = self.unresolved, {}
        try:
            yield self.unresolved
        finally:
            self.unresolved = outer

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
        name = name.lstrip("$")
        self.assigned[name] = value
        self._taint.pop(name, None)

    def set_from(self, name: str, template: str) -> None:
        """`set $name template;` -- remembers what the value depended on, so
        the gap is reported where $name is used rather than where it is set."""
        with self.isolated() as found:
            value = self.expand(template)
        self.set(name, value)
        if found:
            self._taint[name.lstrip("$")] = dict(found)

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
            self.unresolved.update(self._taint.get(name, {}))
            return self.assigned[name]
        if name in self.captures:
            return self.captures[name]
        builtin = self._builtin(name)
        if builtin is not None:
            return builtin
        if name in self._map_by_var:
            return self._resolve_map(self._map_by_var[name])
        if name in self._geo_by_var:
            if self._geo_trial is not None:
                return self._geo_trial.get(name, self._geo_by_var[name].default)
            self.unresolved["$" + name] = (
                "set by `geo` from the client address; evaluated only for a "
                "client outside every listed range")
            return self._geo_by_var[name].default
        if not name.isdigit() and name not in _declared_names(self.config):
            self.unresolved["$" + name] = "value not known here; evaluated as empty"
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
        if name == "https":
            return "on" if req.scheme == "https" else ""
        if name == "server_protocol":
            return "HTTP/1.1"
        if name in ("content_type", "content_length"):
            return req.header(name.replace("_", "-"), "")
        if name.startswith("cookie_"):
            return _cookie(req.header("cookie", ""), name[len("cookie_"):])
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
            self.unresolved.update(self._taint.get(name, {}))
            return self._map_cache[name]
        before = (dict(self.captures), dict(self.assigned))
        self._resolving.add(name)
        try:
            with self.isolated() as found:
                result = self._evaluate_map(mp)
            if found and self._same_for_every_client(mp, result, found, before):
                found = {}
        finally:
            self._resolving.discard(name)
        self._map_cache[name] = result
        self._taint[name] = dict(found)
        self.unresolved.update(found)
        return result

    def _evaluate_map(self, mp: MapBlock) -> str:
        source = self.expand(mp.source)
        value, match, entry = _map_lookup(mp, source)
        if self._geo_trial is None:
            self.rules_hit.add(("map", mp.variable, entry))
        # A matching regex entry sets captures as a side effect, exactly
        # like any other regex in nginx; the value may then use them.
        self.set_captures(match)
        return self.expand(value)

    def _same_for_every_client(self, mp: MapBlock, result: str, found: dict,
                               before: tuple) -> bool:
        """Whether `result` holds whatever the `geo` variables turn out to be.

        `map "$office:$uri" $deny` reads $office on every request, but only
        requests for the guarded path depend on it. Without this check one such
        rule would mark the whole site as not verified.
        """
        names = [n.lstrip("$") for n in found]
        if any(n not in self._geo_by_var for n in names):
            return False
        # A value copied by `set` is already fixed, so a trial cannot vary it.
        if any(self._taint.get(n) for n in self.assigned):
            return False
        choices = [self._geo_by_var[n].values for n in names]
        total = 1
        for c in choices:
            total *= len(c)
        if total > _MAX_GEO_COMBINATIONS:
            return False
        saved = (self.captures, self.assigned, self._map_cache, self._taint)
        try:
            for combination in itertools.product(*choices):
                self.captures, self.assigned = dict(before[0]), dict(before[1])
                self._map_cache, self._taint = {}, {}
                self._geo_trial = dict(zip(names, combination))
                with self.isolated() as other:
                    if self._evaluate_map(mp) != result or other:
                        return False
            return True
        finally:
            self.captures, self.assigned, self._map_cache, self._taint = saved
            self._geo_trial = None


def _cookie(header: str, name: str) -> str:
    for part in header.split(";"):
        key, _, value = part.strip().partition("=")
        if key.lower() == name.lower():
            return value
    return ""


def _query_arg(query: str, key: str) -> str:
    for pair in query.split("&"):
        if not pair:
            continue
        k, _, v = pair.partition("=")
        if k == key:
            return v
    return ""


def _map_lookup(mp: MapBlock, source: str) -> tuple:
    """(value template, regex match or None, entry pattern or None)."""
    exact: dict[str, tuple[str, str]] = {}
    regex_entries: list[tuple[re.Pattern, str, str]] = []
    for entry in mp.entries:
        pat = entry.pattern.strip('"')
        if pat.startswith("~*") or pat.startswith("~"):
            icase = pat.startswith("~*")
            body = pat[2:] if icase else pat[1:]
            try:
                regex_entries.append((compile_pcre(body, icase), entry.value.strip('"'),
                                      entry.pattern))
            except PcreError:
                continue
        elif mp.hostnames and pat.startswith("*."):
            # hostnames mode: `*.example.com` matches sub.example.com
            suffix = pat[1:]
            regex_entries.append(
                (re.compile(re.escape(suffix) + "$"), entry.value.strip('"'),
                 entry.pattern)
            )
        else:
            exact[pat] = (entry.value.strip('"'), entry.pattern)

    if source in exact:
        value, entry_pattern = exact[source]
        return value, None, entry_pattern
    for pattern, value, entry_pattern in regex_entries:
        m = pattern.search(source)
        if m:
            return value, m, entry_pattern
    return (mp.default or "").strip('"'), None, None
