# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""The behaviour oracle: one request, one config, one comparable tuple.

    behaviour(config, request) -> Behaviour

Deterministic. No model in the path. Given the same config and request the
tuple is always identical, which is what makes "these two configs are
behaviourally equivalent over this corpus" a checkable statement rather than an
opinion.

The tuple is deliberately *wider* than the routing decision. A migration that
preserves every route and drops a `proxy_set_header` has changed behaviour, and
a diff that only compares upstream URIs cannot see it -- the same blindness that
let a status-only comparison miss `error_page` (FIDELITY.md §3, class 5). So
headers, tuning directives and TLS binding are carried as separate facets and
compared separately, each mapping to its own divergence class.

What the engine cannot simulate is carried too, as `unmodelled`. A location
holding a Lua block is not evidence of equivalence in either direction, and
saying so is the difference between a credible report and a wrong one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..config.model import Config, Location, Server
from ..engine import Request, Trace, evaluate

# ---- directive vocabularies ------------------------------------------------

#: Client-visible response header mutation. `add_header` is already resolved by
#: the engine into `trace.headers_added`; this set is for the upstream side,
#: which the engine deliberately does not apply to the response.
_UPSTREAM_HEADER_DIRECTIVES = ("proxy_set_header", "proxy_hide_header",
                               "proxy_pass_header", "grpc_set_header",
                               "fastcgi_param")

#: Directives that *accumulate* across scopes instead of being overridden by
#: the innermost one. nginx's inheritance is per-directive, and treating a
#: repeatable one as scalar would report an added second `limit_req` as a
#: replacement of the first.
_REPEATABLE = ("limit_req", "limit_conn")

#: Timeouts, buffers and limits. Not routing, but they change what a client
#: experiences, and a migration silently halving `client_max_body_size` breaks
#: uploads while every route still resolves identically. D10, severity Low.
_TUNING_DIRECTIVES = (
    "client_max_body_size", "client_body_timeout", "client_header_timeout",
    "send_timeout", "keepalive_timeout",
    "proxy_connect_timeout", "proxy_read_timeout", "proxy_send_timeout",
    "proxy_buffering", "proxy_buffer_size", "proxy_buffers",
    "proxy_busy_buffers_size", "proxy_request_buffering",
    "proxy_http_version", "proxy_next_upstream",
    "limit_rate", "limit_req", "limit_conn",
)

#: TLS/SNI binding. Changing the certificate a name is served under, or dropping
#: `ssl` from a listen, is a production incident that no route comparison sees.
_TLS_DIRECTIVES = ("ssl_certificate", "ssl_certificate_key", "ssl_protocols",
                   "ssl_ciphers", "ssl_prefer_server_ciphers",
                   "ssl_client_certificate", "ssl_verify_client")

#: Behaviour-bearing directives the engine does not simulate. Their presence
#: makes a location's behaviour partially unknown; their *removal* is a
#: divergence we can name but not evaluate. Both facts are reported.
_UNMODELLED_DIRECTIVES = {
    "access_by_lua_block": "Lua access phase",
    "access_by_lua_file": "Lua access phase",
    "content_by_lua_block": "Lua content phase",
    "content_by_lua_file": "Lua content phase",
    "rewrite_by_lua_block": "Lua rewrite phase",
    "rewrite_by_lua_file": "Lua rewrite phase",
    "header_filter_by_lua_block": "Lua header filter",
    "set_by_lua_block": "Lua variable assignment",
    "auth_request": "subrequest authorisation",
    "mirror": "traffic mirroring",
    "sub_filter": "response body rewriting",
    "js_content": "njs content handler",
    "perl": "embedded perl handler",
    "proxy_ssl_certificate": "upstream client certificate",
    # Access control decides whether a request is served at all, and the engine
    # does not evaluate it -- there is no client address to evaluate it against.
    # A migration that drops `deny all` opens a route to the internet while
    # every location, upstream and URI stays identical, so leaving these out
    # entirely would let the most consequential possible change pass as
    # equivalent. Found by the G3 harvest, 9 September 2026.
    "allow": "IP access control",
    "deny": "IP access control",
    "satisfy": "combined access/auth requirement",
    "auth_basic_user_file": "HTTP basic authentication",
}

#: Directives whose effect a Behaviour already carries in a field of its own:
#: the engine evaluated them into the outcome, or a facet compares them. What is
#: left over in a scope is what a change of location could still alter unseen.
_COMPARED_ELSEWHERE = frozenset({
    "rewrite", "return", "if", "break",
    "proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass",
    "add_header", "more_set_headers", "expires",
    "server_name", "listen",
    # logging: no effect on the response
    "access_log", "error_log", "log_not_found", "log_subrequest", "rewrite_log",
    *_UPSTREAM_HEADER_DIRECTIVES, *_TUNING_DIRECTIVES, *_TLS_DIRECTIVES,
})

#: Directives that only matter while their controlling directive is enabled.
#: A `auth_basic_user_file` inherited from the server means nothing under a
#: location that has switched `auth_basic off`.
_COMPANIONS = {"auth_basic_user_file": "auth_basic"}

#: Directives whose *effect* can be switched off by an inner scope, so presence
#: alone does not make a location unsimulable. `auth_basic off;` in a location
#: under a server-level `auth_basic "realm";` genuinely removes the challenge --
#: treating the location as unverifiable because an outer scope mentions the
#: directive would decline to check routes that are perfectly checkable.
_SWITCHABLE = {"auth_basic": ("off", "HTTP basic authentication")}


# ---- the tuple -------------------------------------------------------------

@dataclass(frozen=True)
class Behaviour:
    """The comparable result of one request against one config.

    Every field is hashable and order-stable so that two Behaviours compare
    with `==` and the differ never has to know what any of them mean.
    """

    server: str = ""                   # identity of the winning server block
    location: str = ""                 # winning location label ("" = server root)
    #: Which location block was selected, as nginx identifies it: the pattern
    #: and whether it is a regex. Deliberately *not* the label, because the
    #: label carries the modifier -- and `^~` changes only precedence, not which
    #: block runs. Comparing labels reports `/static/` -> `^~ /static/` as a
    #: divergence for a request whose handling is byte-for-byte identical, and
    #: a verification tool that cries wolf is worse than none.
    location_id: str = ""
    action: str = ""                   # proxy|return|redirect|static|try_files|error|none
    upstream: str = ""                 # upstream name or literal host
    upstream_uri: str = ""             # URI as forwarded to the backend
    status: int = 0
    status_class: str = ""             # "2xx" | "3xx" | ... | "" when N/A
    body: Optional[str] = None
    redirect_target: Optional[str] = None
    rewrite_chain: tuple = ()          # ordered (uri_before, uri_after) pairs
    headers_client: tuple = ()         # ((name, value), ...) sorted
    headers_upstream: tuple = ()       # ((directive, args), ...) source order
    tuning: tuple = ()                 # ((directive, args), ...) sorted
    tls: tuple = ()                    # ((key, value), ...) sorted
    unmodelled: tuple = ()             # ((directive, description), ...) sorted
    warnings: tuple = ()               # engine-reported simulation gaps
    #: Every directive in force that no other field reflects (`root`, `internal`,
    #: `proxy_cache`, `try_files` ...), so "a different block, but nothing about
    #: the request changed" can be told from "nothing we looked at changed".
    residual: tuple = ()
    #: How the upstream is reached: scheme, then the servers behind its name.
    #: Comparing only the name calls a pool that moved to other machines equal.
    upstream_detail: tuple = ()
    balancing: tuple = ()              # method and weights: who gets how much
    try_code: int = 0                  # `try_files ... =404`
    #: What answers when `try_files` finds no file; a Behaviour, or None
    fallback: Optional["Behaviour"] = None
    #: Every location the request entered, not only the one that decided it. A
    #: `rewrite ... last` hands the request to a second location; both took
    #: part in routing it, and coverage that counted only the last would report
    #: a fully exercised `/legacy/` block as never reached. Ids, not labels,
    #: for the same reason `location_id` is.
    visited: tuple = ()

    # -- the facets the differ compares, named so classification reads clearly

    @property
    def route(self) -> tuple:
        """Where the request landed: server + location."""
        return (self.server, self.location)

    @property
    def terminal(self) -> tuple:
        """What finally happened, ignoring where it was decided."""
        return (self.action, self.status, self.body, self.redirect_target)

    @property
    def is_simulable(self) -> bool:
        return not self.unmodelled and not self.warnings

    def as_dict(self) -> dict:
        return {
            "server": self.server,
            "location": self.location,
            "location_id": self.location_id,
            "action": self.action,
            "upstream": self.upstream,
            "upstream_uri": self.upstream_uri,
            "status": self.status,
            "status_class": self.status_class,
            "body": self.body,
            "redirect_target": self.redirect_target,
            "rewrite_chain": [list(p) for p in self.rewrite_chain],
            "headers_client": [list(p) for p in self.headers_client],
            "headers_upstream": [list(p) for p in self.headers_upstream],
            "tuning": [list(p) for p in self.tuning],
            "tls": [list(p) for p in self.tls],
            "unmodelled": [list(p) for p in self.unmodelled],
            "warnings": list(self.warnings),
        }

    def summary(self) -> str:
        """One line, for a report row."""
        if self.action == "proxy":
            return f"proxy -> {self.upstream}{self.upstream_uri}"
        if self.action == "redirect":
            return f"{self.status} redirect -> {self.redirect_target}"
        if self.action == "return":
            return f"return {self.status}" + (f" {self.body!r}" if self.body else "")
        if self.action == "static":
            return f"static {self.upstream_uri}" if self.upstream_uri else "static"
        if self.action == "try_files":
            return f"try_files -> {self.upstream_uri or '(fallback)'}"
        if self.action == "none":
            return "no server matched"
        return self.action or "unknown"


# ---- extraction ------------------------------------------------------------

def behaviour(config: Config, request: Request) -> Behaviour:
    """Evaluate `request` against `config` and reduce the trace to a tuple."""
    return from_trace(evaluate(config, request), config)


def from_trace(trace: Trace, config: Config) -> Behaviour:
    """Reduce an already-computed Trace. Split out so a caller that needs the
    full trace for a witness does not have to evaluate twice."""
    server = trace.server_block
    location = trace.location.location if trace.location else None

    chain = _chain(trace, location)

    out = trace.outcome
    kind = out.kind if out else "none"
    status = int(getattr(out, "status", 0) or 0)

    return Behaviour(
        server=_server_key(server, config),
        location=location.label if location else "",
        location_id=location_id(location),
        action=kind,
        upstream=str(getattr(out, "upstream", "") or ""),
        upstream_uri=_terminal_uri(out, kind),
        status=status,
        status_class=f"{status // 100}xx" if status else "",
        body=getattr(out, "body", None),
        redirect_target=getattr(out, "location_header", None),
        rewrite_chain=_rewrite_chain(trace),
        headers_client=_client_headers(trace, server, chain, config),
        headers_upstream=_upstream_headers(server, chain, config),
        tuning=_directives(server, chain, _TUNING_DIRECTIVES, sort=True,
                           http=config.http_directives),
        tls=_tls_facet(server, config),
        # An undetermined variable is the same kind of gap as a directive the
        # engine does not evaluate, and removing one the same kind of change.
        unmodelled=tuple(sorted({**dict(_unmodelled(server, chain,
                                                    config.http_directives)),
                                 **trace.unresolved}.items())),
        warnings=tuple(trace.warnings),
        residual=_residual(server, chain, config),
        upstream_detail=_upstream_detail(out, config),
        balancing=_balancing(out, config),
        try_code=int(getattr(out, "fallback_code", 0) or 0),
        visited=tuple(location_id(m.location) for m in trace.locations_visited
                      if m.location is not None),
    )


def _chain(trace: Trace, location: Optional[Location]) -> list:
    """The winning location preceded by the locations it is nested in."""
    if location is None:
        return []
    for match in (trace.location, *reversed(trace.locations_visited)):
        if match is not None and match.location is location:
            return list(match.chain or [location])
    return [location]


def _client_headers(trace: Trace, server, chain, config: Config) -> tuple:
    """`add_header` results, plus `expires`, which writes Cache-Control and
    Expires. Its innermost value wins, as nginx inherits it."""
    found = list(trace.header_list)
    expires = None
    for scope in _scopes(server, chain, config.http_directives):
        for d in scope:
            if d.get("directive") == "expires":
                expires = " ".join(str(a) for a in d.get("args", []))
    if expires is not None:
        found.append(("expires", expires))
    return tuple(sorted(found))


def _upstream_headers(server, chain, config: Config) -> tuple:
    """Header directives towards the backend that are in force, source order.

    Each of these is inherited only by a scope that has none of its own kind:
    one `proxy_set_header` in a location discards the server's `Host`, which is
    a change this comparison exists to show. Measured on 1.24.0.
    """
    out: list = []
    for name in _UPSTREAM_HEADER_DIRECTIVES:
        in_force: list = []
        for scope in _scopes(server, chain, config.http_directives):
            here = [(name, " ".join(str(a) for a in d.get("args", [])))
                    for d in scope if d.get("directive") == name]
            in_force = here or in_force
        out += in_force
    return tuple(out)


def _pool(out, config: Config):
    name = str(getattr(out, "upstream", "") or "")
    return config.upstreams.get(name)


def _upstream_detail(out, config: Config) -> tuple:
    if out is None or out.kind != "proxy":
        return ()
    scheme = str(getattr(out, "target_url", "") or "").partition("://")[0]
    pool = _pool(out, config)
    servers = () if pool is None else tuple(sorted(
        s.address + (" down" if s.down else "") + (" backup" if s.backup else "")
        for s in pool.servers))
    return (scheme, servers)


def _balancing(out, config: Config) -> tuple:
    pool = _pool(out, config)
    if pool is None:
        return ()
    return (("balancing", pool.method),
            *sorted(("server", s.raw) for s in pool.servers))


def _residual(server, chain, config: Config) -> tuple:
    """Directives in force for the request that no other field reflects.

    An inner scope replaces an outer one per directive name. `error_page` is
    kept although the engine applies it: the outcome shows only the codes nginx
    itself produced, and an upstream error would take a path no probe sees.
    """
    in_force: dict = {}
    for scope in _scopes(server, chain, config.http_directives):
        here: dict = {}
        for d in scope:
            name = d.get("directive")
            if name in _COMPARED_ELSEWHERE:
                continue
            here.setdefault(name, []).append(_freeze(d))
        in_force.update(here)
    return tuple(sorted((name, tuple(nodes)) for name, nodes in in_force.items()))


def _freeze(node: dict) -> tuple:
    return (node.get("directive"), tuple(str(a) for a in node.get("args", [])),
            tuple(_freeze(c) for c in node.get("block", []) or []))


def location_id(location: Optional[Location]) -> str:
    """Identity of a location block: what nginx selects on.

    `location /x`, `location ^~ /x` and `location = /x` are the same block under
    three precedence rules. A request that lands in it lands in it; requests
    that *stop* landing in it show up as a different winner, which is the
    divergence worth reporting.
    """
    if location is None:
        return ""
    return f"{'regex' if location.kind.is_regex else 'prefix'}:{location.pattern}"


def _server_key(server: Optional[Server], config: Config) -> str:
    """A stable identity for a server block that survives reordering.

    Line numbers would make every insertion look like a divergence, so the key
    is what nginx actually selects on: the listen ports and the server names.
    """
    if server is None:
        return ""
    ports = sorted({l.port for l in server.listens}) or [80]
    names = sorted(n for n in server.server_names if n) or ["_"]
    listen = ",".join(str(p) for p in ports)
    return f"{':'.join(names)}@{listen}"


def _terminal_uri(out, kind: str) -> str:
    if kind == "proxy":
        return str(getattr(out, "target_uri", "") or "")
    if kind == "static":
        return str(getattr(out, "resolved_path", "") or "")
    if kind == "try_files":
        return str(getattr(out, "fallback_uri", "") or "")
    return ""


def _rewrite_chain(trace: Trace) -> tuple:
    """Ordered URI transformations. Only steps that actually changed the URI --
    a `rewrite` that matched nothing is not part of the chain."""
    chain = []
    for step in trace.steps:
        if step.uri_before is None or step.uri_before == step.uri_after:
            continue
        chain.append((step.uri_before, step.uri_after or ""))
    return tuple(chain)


def _scopes(server: Optional[Server], chain,
            http: Optional[list] = None) -> list:
    """Directive lists from outermost to innermost. Inner wins on conflict."""
    out = []
    if http:
        out.append(http)
    if server is not None:
        out.append(server.directives)
    if isinstance(chain, Location):
        chain = [chain]
    for location in chain or []:
        out.append(location.directives)
    return out


def _directives(server, chain, names: tuple, *, sort: bool,
                http: Optional[list] = None) -> tuple:
    """Collect `names` across scopes as ((directive, joined-args), ...).

    `sort=False` keeps source order and every occurrence, for the header
    directives, which are repeatable by nature. `sort=True` applies nginx's
    inheritance to the tuning set: the innermost scope replaces an outer value,
    except for the directives in `_REPEATABLE`, which accumulate.
    """
    collected: list = []
    for scope in _scopes(server, chain, http):
        for d in scope:
            name = d.get("directive")
            if name not in names:
                continue
            entry = (name, " ".join(str(a) for a in d.get("args", [])))
            if sort and name not in _REPEATABLE:
                collected = [c for c in collected if c[0] != name]
            collected.append(entry)
    return tuple(sorted(collected)) if sort else tuple(collected)


def _tls_facet(server: Optional[Server], config: Config) -> tuple:
    """TLS/SNI binding: whether the listener terminates TLS, and with what."""
    if server is None:
        return ()
    facet = {("listen.ssl", "yes" if any(l.ssl for l in server.listens) else "no")}
    own = {d.get("directive") for d in server.directives}
    inherited = [d for d in config.http_directives if d.get("directive") not in own]
    for d in inherited + server.directives:
        if d.get("directive") in _TLS_DIRECTIVES:
            facet.add((d["directive"], " ".join(str(a) for a in d.get("args", []))))
    return tuple(sorted(facet))


def unmodelled_directives(server: Optional[Server],
                          location: Optional[Location]) -> tuple:
    """Public form of :func:`_unmodelled`, for callers outside this package.

    The differential harness uses it to tell an *out-of-scope* request from a
    wrong one: if the matched location carries a directive the engine does not
    evaluate, the engine is not predicting that request's outcome and nginx's
    answer is not evidence against it.
    """
    return _unmodelled(server, location)


def _unmodelled(server: Optional[Server], chain, http: Optional[list] = None) -> tuple:
    """Directives in the winning path whose effect the engine does not evaluate.

    Reported rather than guessed: §14 of the specification. "3 locations could
    not be verified" is a credible report; a wrong answer is not.
    """
    found = {}
    switchable: dict = {}
    for scope in _scopes(server, chain, http):
        for d in scope:
            name = d.get("directive")
            if name in _UNMODELLED_DIRECTIVES:
                found[name] = _UNMODELLED_DIRECTIVES[name]
            elif name in _SWITCHABLE:
                # Innermost wins, exactly as nginx resolves it.
                args = [str(a) for a in d.get("args", [])]
                switchable[name] = args[0] if args else ""
    for name, value in switchable.items():
        off_value, description = _SWITCHABLE[name]
        if value != off_value:
            found[name] = description
    for companion, controller in _COMPANIONS.items():
        if switchable.get(controller) == _SWITCHABLE[controller][0]:
            found.pop(companion, None)
    return tuple(sorted(found.items()))
