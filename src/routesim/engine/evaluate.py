# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Top-level evaluation: request in, :class:`Trace` out.

Models nginx's phase ordering closely enough to predict real routing:

    server selection
      -> server-level rewrite phase (rewrite / return / if)
      -> location matching  (re-run on `rewrite ... last`, capped at 10 cycles)
      -> location rewrite phase
      -> content phase (proxy_pass / try_files / return / static)
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Optional

from ..config.pcre import PcreError, compile_pcre
from ..config.model import Config, Location, Server, parse_error_pages
from .directives import Cond, ProxyTarget, compute_proxy_target, eval_condition
from .location import LocationMatch, MatchRule, find_named, match_location
from .request import Request
from .server_select import select_server
from .uri import (collapse_leading_slashes, normalize, redirect_uri,
                  unescape_config_string)
from .trace import (
    Outcome,
    ProxyOutcome,
    ReturnOutcome,
    StaticOutcome,
    Step,
    Trace,
    TryFilesOutcome,
)
from .variables import Variables
from .fs import DEFAULT_ROOT, VirtualFS, first, join as fs_join, resolve_root

MAX_REWRITE_CYCLES = 10

# Control signals returned by the rewrite phase.
_CONTINUE = "continue"    # keep processing content phase in this location
_RESTART = "restart"      # `rewrite ... last` -> re-run location matching
_TERMINAL = "terminal"    # outcome already set (return / redirect / proxy)


#: nginx aborts an internal-redirect chain rather than looping forever.
MAX_ERROR_PAGE_DEPTH = 10


def _split_after_authority(url: str) -> tuple:
    """Split `scheme://host` from the path, so only the path is re-escaped."""
    match = re.match(r"^([a-zA-Z$][^/]*//[^/]*)(/)(.*)$", url)
    if not match:
        return url, "", ""
    return match.group(1), match.group(2), match.group(3)


def _is_bodyless(status: int) -> bool:
    """Statuses that cannot carry a response body (RFC 9110 §6.4.1)."""
    return status == 204 or status == 304 or 100 <= status < 200


def evaluate(config: Config, request: Request, *,
             fs: Optional[VirtualFS] = None, _internal: bool = False) -> Trace:
    """Resolve `request` against `config`.

    With `fs`, filesystem-dependent outcomes (`try_files`, static files,
    directory indexes) are resolved against that virtual filesystem instead of
    being reported unresolved. See `engine/fs.py`.
    """
    engine = _Engine(config, request, fs=fs, internal=_internal)
    trace = engine.run()
    engine.finish_headers()
    return _apply_error_page(config, request, trace, fs)


def evaluate_fallback(config: Config, request: Request, trace: Trace) -> Optional[Trace]:
    """What answers when `try_files` finds no file, or None if nothing does.

    `evaluate` stops at the `try_files` because whether a file exists is not in
    the config. The fallback is, and it is where most dynamic requests go.
    """
    target = getattr(trace.outcome, "fallback_uri", None)
    if not target:
        return None
    if not target.startswith("@"):
        if not target.startswith("/"):
            return None
        return evaluate(config, request.with_uri(target), _internal=True)
    engine = _Engine(config, request, internal=True)
    result = engine.run(start_named=target)
    engine.finish_headers()
    return _apply_error_page(config, request, result)


def _error_pages_for(trace: Trace, server) -> list:
    """Every `error_page` in scope, innermost location first.

    nginx inherits `error_page` from server into location, and a location-level
    directive replaces the inherited set rather than adding to it -- so source
    order here is innermost-first and the first matching entry wins.
    """
    pages = []
    lm = trace.location
    if lm is not None and lm.location is not None:
        for loc in reversed(lm.chain or [lm.location]):
            pages += parse_error_pages(loc.directives)
    pages += parse_error_pages(server.directives)
    return pages


def _recurses(trace: Trace, server) -> bool:
    """`recursive_error_pages`, innermost setting first; off by default."""
    lm = trace.location
    chain = []
    if lm is not None and lm.location is not None:
        chain = list(reversed(lm.chain or [lm.location]))
    for directives in [loc.directives for loc in chain] + [server.directives]:
        for node in directives:
            if node.get("directive") == "recursive_error_pages":
                return node.get("args") == ["on"]
    return False


def _is_error_response(outcome) -> bool:
    """Whether nginx generated this error itself.

    `return 404;` is one. `return 404 "text";` is an ordinary response with an
    unusual status: no `error_page` applies to it. An empty text counts as none.
    """
    return (outcome is not None and outcome.kind == "return"
            and not getattr(outcome, "body", None))


def _apply_error_page(config: Config, request: Request, trace: Trace,
                      fs: Optional[VirtualFS] = None) -> Trace:
    """Serve an `error_page` target in place of an error response.

    Without `=` the *status is preserved* and only the body changes, which is
    why a differential comparison that looks at status alone cannot observe
    this directive at all.

    Two rules decide the status, both measured on 1.28.3. The code an
    `error_page` sets holds only while its target answers normally: a target
    that fails with an error of its own answers with that error. And unless
    `recursive_error_pages` is on, that second error gets no page.
    """
    current = trace
    #: nginx's r->err_status: what the response will be sent with, if anything
    forced: Optional[int] = None
    first: Optional[int] = None
    recursing = False
    hops = 0

    while _is_error_response(current.outcome):
        status = getattr(current.outcome, "status", 0)
        if not status or current.server is None or current.server.server is None:
            break
        server = current.server.server
        page = next((p for p in _error_pages_for(current, server)
                     if status in p.codes), None)
        if page is None or (hops and not recursing):
            break
        if hops >= MAX_ERROR_PAGE_DEPTH:
            trace.add("error-page", f"aborted after {MAX_ERROR_PAGE_DEPTH} internal "
                                    "redirects (cycle)")
            # nginx gives up with a 500 of its own, which gets no page either.
            trace.outcome = ReturnOutcome(
                kind="return", summary="HTTP 500 (error_page cycle)", status=500)
            return trace
        recursing = _recurses(current, server)

        trace.add("error-page",
                  f"{status} -> {page.target}"
                  + (f" (status {page.override})" if page.override is not None else
                     " (handler status)" if page.use_handler_status else
                     f" (status {status} preserved)"))

        named = page.target.startswith("@")
        engine = _Engine(config, request if named else request.with_uri(page.target),
                         fs=fs, internal=True)
        sub = engine.run(start_named=page.target) if named else engine.run()
        engine.finish_headers()
        if sub.outcome is None:
            break

        first = first or status
        forced = (None if page.use_handler_status
                  else page.override if page.override is not None else status)
        trace.headers_added, trace.header_list = sub.headers_added, sub.header_list
        trace.steps.extend(sub.steps)
        trace.unresolved.update(sub.unresolved)
        trace.rules_hit.update(sub.rules_hit)
        current = sub
        hops += 1

    if hops:
        new = current.outcome
        if new.kind == "return":
            own = getattr(new, "status", 0)
            failed = _is_error_response(new) and own >= 400
            final = own if failed or forced is None else forced
            new = replace(new, status=final,
                          summary=f"{new.summary} (via error_page {first})")
        trace.outcome = new
    return trace


class _Engine:
    def __init__(self, config: Config, request: Request,
                 fs: Optional[VirtualFS] = None, internal: bool = False):
        self.config = config
        self.request = request
        self.fs = fs
        #: nginx's r->internal for the reasons the URI does not record: an
        #: error_page redirect or a jump to a named location. A rewrite that
        #: changes the URI also makes the request internal; nginx sets that in
        #: the same place it clears valid_unparsed_uri, so it is read from
        #: uri_ever_rewritten (ngx_http_script.c, ngx_http_core_module.c).
        self._internal = internal
        #: a named location a try_files fallback jumped to; picked up by the
        #: location loop, which also counts it against the redirect limit
        self._pending_named: Optional[str] = None
        self.location_uri_changed = False
        self._parent_map: Optional[dict] = None
        self.trace = Trace(
            request_method=request.method,
            request_uri=request.uri,
            request_host=request.host,
        )
        self.trace.warnings.extend(config.warnings)
        self.vars = Variables(config, request)
        self.trace.rules_hit = self.vars.rules_hit
        self.trace.unresolved = self.vars.unresolved   # same object, filled as we go
        self.original_uri = request.uri   # raw, undecoded -> $request_uri, no-URI proxy
        # Two flavors of "the URI was rewritten":
        #  * uri_rewritten     -- did *this* location rewrite it? (per-location;
        #    reset on a `last` restart) -> controls proxy_pass URI substitution.
        #  * uri_ever_rewritten -- did *any* rewrite fire during the request?
        #    (global; never reset) -> nginx's `valid_unparsed_uri`, controls
        #    whether a no-URI proxy_pass forwards the raw original URI.
        self.uri_rewritten = False
        self.uri_ever_rewritten = False
        self._rewrite_cache: dict[str, re.Pattern] = {}
        self.root: Optional[str] = None
        self.break_rewrites = False
        self._if_headers: list = []     # headers set inside an `if` that was taken

    # ---- orchestration -----------------------------------------------------

    def run(self, start_named: str | None = None) -> Trace:
        sm = select_server(self.config, self.request)
        self.trace.server = sm
        if sm.server is None:
            self.trace.add("server-select", sm.reason)
            self.trace.outcome = Outcome("error", sm.reason)
            return self.trace

        server = sm.server
        self.trace.add("server-select", sm.reason)
        # $server_name is the server's *primary* name -- the first one listed --
        # whichever of its names the Host header matched (measured: Host
        # inana.top on `server_name www.inana.top inana.top` gives www.).
        self.vars.server_name = server.server_names[0] if server.server_names else ""
        self.vars.set_captures(sm.captures)
        self.vars.request_uri_override = self.original_uri

        # Normalize the URI (percent-decode, merge slashes, resolve dot-segments)
        # exactly as nginx does before matching a location.
        norm, reason = normalize(self.request.path, _merge_slashes(self.config, server))
        if norm is None:
            self.trace.add("normalize", f"URI rejected: {reason}")
            self.trace.outcome = ReturnOutcome(
                kind="return", summary=f"HTTP 400 ({reason})", status=400
            )
            return self.trace
        if norm != self.request.path:
            query = self.request.query
            self.trace.steps.append(
                Step("normalize", f"URI normalized ({reason})", self.request.path, norm)
            )
            self.request = self.request.with_uri(norm + ("?" + query if query else ""))
            self.vars.request = self.request

        self._collect_root(server.directives)

        # server-level rewrite phase (before any location is chosen)
        signal = self._rewrite_phase(server.directives, phase="server-rewrite")
        if signal == _TERMINAL:
            return self.trace

        # An error_page target of the form `@name` jumps straight to that
        # location; named locations are never reached by URI matching. A
        # try_files fallback of that form arrives the same way, mid-loop.
        self._pending_named = start_named

        # location matching loop (restarts on `rewrite ... last` and on the
        # internal redirects of try_files and index)
        for cycle in range(MAX_REWRITE_CYCLES + 1):
            if cycle == MAX_REWRITE_CYCLES:
                self.trace.add("rewrite", f"exceeded {MAX_REWRITE_CYCLES} rewrite cycles")
                self.trace.outcome = ReturnOutcome(
                    kind="error", summary="rewrite or internal redirection cycle", status=500
                )
                return self.trace

            if self._pending_named is not None:
                name, self._pending_named = self._pending_named, None
                named = find_named(server.locations, name)
                if named is None:
                    self.trace.add("location", f"no such named location {name}")
                    self.trace.outcome = Outcome("error", f"unknown location {name}")
                    return self.trace
                self._internal = True
                self.trace.add("location", f"internal redirect to {named.label}")
                self.trace.locations_visited.append(
                    LocationMatch(location=named, rule="internal redirect"))
                self._collect_root(named.directives)
                if self._limit_except(named) == _TERMINAL:
                    return self.trace
                self.break_rewrites = False
                self.location_uri_changed = False
                signal = self._rewrite_phase(named.directives, phase="rewrite")
                if signal == _TERMINAL:
                    return self.trace
                if signal == _RESTART or self.location_uri_changed:
                    continue
                if self._content_phase(named) == _RESTART:
                    continue
                return self.trace

            # A `rewrite ... last` re-enters this loop with a fresh location, so
            # the "rewrite changed $uri" state is per-location, not global: the
            # new location's proxy_pass does normal prefix substitution.
            self.uri_rewritten = False
            lm = match_location(server.locations, self.request.path)
            self.trace.enter(lm)
            if not lm.matched:
                self.trace.add("location", MatchRule.NONE)
                if self._content_phase(None) == _RESTART:
                    continue
                return self.trace

            self.trace.add(
                "location",
                f"matched {lm.location.label} via {lm.rule}"
                + (f" (line {lm.location.line})" if lm.location.line else ""),
            )
            # ngx_http_core_find_config_phase: an `internal` location answers
            # an external request with 404, before the trailing-slash redirect.
            if (not (self._internal or self.uri_ever_rewritten)
                    and any(d["directive"] == "internal" for d in lm.location.directives)):
                self.trace.add("location", f"{lm.location.label} is internal; "
                                           "an external request gets 404")
                self.trace.outcome = ReturnOutcome(
                    kind="return", summary="HTTP 404 (internal location)", status=404)
                return self.trace
            if lm.auto_redirect:
                self._auto_redirect(lm.location)
                return self.trace
            self.vars.set_captures(lm.regex_captures)
            self._collect_root(lm.location.directives)
            if self._limit_except(lm.location) == _TERMINAL:
                return self.trace

            self.break_rewrites = False
            self.location_uri_changed = False
            signal = self._rewrite_phase(lm.location.directives, phase="rewrite")
            if signal == _TERMINAL:
                return self.trace
            if signal == _RESTART:
                continue
            if self.location_uri_changed:
                # nginx's post-rewrite phase: a location-level rewrite without
                # a flag still changed the URI, so the location is searched
                # again once the remaining rewrite directives have run.
                self.trace.add("rewrite", "URI changed without a flag; searching locations again")
                continue
            # _CONTINUE -> content phase in the matched location
            if self._content_phase(lm.location) == _RESTART:
                continue
            return self.trace

        return self.trace  # unreachable

    # ---- rewrite phase -----------------------------------------------------

    def _rewrite_phase(self, directives: list[dict], phase: str,
                       in_if: bool = False) -> str:
        for node in directives:
            d = node["directive"]
            args = node.get("args", [])
            if d == "set":
                if len(args) >= 2:
                    self.vars.set_from(args[0], args[1])
                    with self.vars.isolated():
                        self.trace.add(phase, f"set {args[0]} = {self.vars.get(args[0])!r}")
            elif d == "return":
                self._do_return(args, phase)
                return _TERMINAL
            elif d == "rewrite":
                sig = self._do_rewrite(args, phase)
                if sig in (_TERMINAL, _RESTART):
                    return sig
                if self.break_rewrites:
                    return _CONTINUE
            elif d == "if":
                sig = self._do_if(node, phase)
                if sig in (_TERMINAL, _RESTART):
                    return sig
                if self.break_rewrites:
                    return _CONTINUE
            elif d in ("root", "alias"):
                self.root = args[0] if args else self.root
            elif in_if and d in ("add_header", "more_set_headers"):
                self._if_headers.append((d, args))
            elif d == "proxy_set_header":
                pass  # not visible to the client; noted only in verbose modes
        return _CONTINUE

    def _do_if(self, node: dict, phase: str) -> str:
        args = node.get("args", [])
        result, match, desc = eval_condition(args, self.vars)
        if result == Cond.UNKNOWN:
            self.trace.add("if", f"if ({desc}) -> UNKNOWN, branch skipped")
            self.trace.warnings.append(f"if ({desc}): condition not simulated; branch skipped")
            return _CONTINUE
        self.trace.add("if", f"if ({desc}) -> {result}")
        if result != Cond.TRUE:
            return _CONTINUE
        self.trace.rules_hit.add(id(args))
        if match is not None:
            self.vars.set_captures(match)
        return self._rewrite_phase(node.get("block", []), phase, in_if=True)

    def _do_rewrite(self, args: list[str], phase: str) -> str:
        if len(args) < 2:
            return _CONTINUE
        pattern, replacement = args[0], args[1]
        flag = args[2] if len(args) > 2 else ""
        regex = self._compile(pattern)
        if regex is None:
            return _CONTINUE
        before = self.request.path
        m = regex.search(before)
        if not m:
            return _CONTINUE
        self.trace.rules_hit.add(id(args))
        self.vars.set_captures(m)

        # A replacement ending in `?` suppresses nginx's automatic appending of
        # the original query string. Without it nginx appends `$args` on top of
        # whatever the replacement already produced, which is why
        # `rewrite ^ https://$host$request_uri permanent` on `/p?a=1` redirects
        # to `/p?a=1?a=1` -- measured against 1.28.3, and the reason the
        # `$request_uri?` idiom exists. The marker is stripped, never emitted.
        drop_args = replacement.endswith("?")
        new_target = self.vars.expand(replacement[:-1] if drop_args else replacement)

        # Absolute URL (or $scheme...) always produces a redirect.
        if re.match(r"^(https?://|\$scheme)", new_target):
            status = 301 if flag == "permanent" else 302
            scheme_host, sep, path = _split_after_authority(new_target)
            if sep:
                new_target = scheme_host + sep + redirect_uri(path)
            if not drop_args and self.request.query:
                # Unconditional, even when the replacement already ends in a
                # query: `rewrite ^ https://$host$request_uri permanent` on
                # `/p?a=1` really does redirect to `/p?a=1?a=1`. Guarding on an
                # existing `?` looks tidier and disagrees with nginx.
                new_target += "?" + self.request.query
            self._set_redirect(status, new_target, phase, note="rewrite to absolute URL")
            return _TERMINAL

        if new_target == "":
            # A replacement that expands to nothing is not a URI, and nginx
            # refuses the request rather than forwarding an empty one. Reached
            # by `rewrite ^/api(.*)$ $1 break;` on exactly `/api`, where the
            # capture is empty -- a real config in the G3 corpus, and the shape
            # is common enough that predicting a proxy here is a live wrong
            # answer. Measured against 1.28.3 for both `break` and `last`.
            self.trace.add(phase, f"rewrite {pattern!r} produced an empty URI")
            self.trace.outcome = ReturnOutcome(
                kind="error", summary="rewrite produced an empty URI", status=500)
            return _TERMINAL

        new_uri = self._apply_uri(new_target, keep_args=not drop_args)
        self.trace.steps.append(
            Step(phase, f"rewrite {pattern!r} -> {replacement!r}"
                 + (f" [{flag}]" if flag else ""), before, self.request.path)
        )

        if flag == "redirect":
            self._set_redirect(302, new_uri, phase, note="rewrite [redirect]")
            return _TERMINAL
        if flag == "permanent":
            self._set_redirect(301, new_uri, phase, note="rewrite [permanent]")
            return _TERMINAL
        if flag == "last":
            return _RESTART
        if flag == "break":
            self.break_rewrites = True
            self.location_uri_changed = False
            return _CONTINUE
        if phase == "rewrite":
            self.location_uri_changed = True
        return _CONTINUE  # no flag: keep processing subsequent rewrites

    # ---- content phase -----------------------------------------------------

    def _content_phase(self, location: Optional[Location]) -> Optional[str]:
        if self.fs is not None:
            signal = self._fs_content(location)
            if signal is not None:
                return signal
        directives = location.directives if location else []
        for node in directives:
            d = node["directive"]
            args = node.get("args", [])
            if d == "return":
                self._do_return(args, "content")
                return
            if d in ("proxy_pass", "grpc_pass", "uwsgi_pass", "fastcgi_pass", "scgi_pass"):
                self._do_proxy(d, args, location)
                return
            if d == "try_files":
                self._do_try_files(args)
                return
            if d in ("root", "alias"):
                self.root = args[0] if args else self.root
        # No explicit content handler -> static file serving from root.
        self._do_static(location)

    def _do_proxy(self, directive: str, args: list[str], location: Optional[Location]) -> None:
        if not args:
            self.trace.outcome = Outcome("error", f"{directive} with no argument")
            return
        value = args[0]
        if directive != "proxy_pass":
            # fastcgi/uwsgi/etc: pass to an app server; no URI substitution rules.
            host = self.vars.expand(value)
            up, servers = self._resolve_upstream(host)
            self.trace.outcome = ProxyOutcome(
                kind="proxy",
                summary=f"{directive} -> {up}",
                upstream=up,
                target_uri=self.request.uri,
                target_url=f"{directive.split('_')[0]}://{host}",
                resolved_servers=servers,
            )
            return

        loc_prefix = location.pattern if (location and location.kind.is_prefix) else ""
        is_prefix = bool(location and location.kind.is_prefix)
        target: ProxyTarget = compute_proxy_target(
            value, self.request.path, loc_prefix, is_prefix, self.vars
        )
        if self.uri_rewritten:
            # A rewrite changed $uri, so nginx can't tell which part to replace:
            # it forwards the full rewritten URI, ignoring any proxy_pass URI.
            uri = self.request.uri
        elif not target.had_uri:
            # No URI in proxy_pass (literal *or* variable host): forward the raw
            # original request URI, but only if NO rewrite ever fired -- once one
            # does, nginx forwards the current (rewritten, normalized) URI.
            #
            # "Raw" is raw except for one thing: a leading run of slashes is
            # collapsed to one. Interior doubles, dot segments and
            # percent-encoding all survive. See `collapse_leading_slashes`.
            uri = (collapse_leading_slashes(self.original_uri)
                   if not self.uri_ever_rewritten else self.request.uri)
        else:
            uri = target.uri
            if self.request.query:
                sep = "&" if "?" in uri else "?"
                uri = f"{uri}{sep}{self.request.query}"
        up, servers = self._resolve_upstream(target.host)
        full = f"{target.scheme}://{target.host}{uri}"
        self.trace.add("content", f"proxy_pass -> {full}  ({target.note})")
        self.trace.outcome = ProxyOutcome(
            kind="proxy",
            summary=f"proxy to {up}, URI {uri}",
            upstream=up,
            target_uri=uri,
            target_url=full,
            resolved_servers=servers,
        )

    def _do_try_files(self, args: list[str]) -> None:
        if not args:
            return
        candidates = [self.vars.expand(a) for a in args[:-1]]
        fallback = self.vars.expand(args[-1])
        fallback_uri = None
        fallback_code = None
        if fallback.startswith("="):
            try:
                fallback_code = int(fallback[1:])
            except ValueError:
                fallback_code = None
        else:
            fallback_uri = fallback
        summary = (
            f"try {', '.join(candidates)} then "
            + (f"={fallback_code}" if fallback_code is not None else f"internal redirect to {fallback_uri}")
        )
        self.trace.add("content", f"try_files {summary}")
        self.trace.outcome = TryFilesOutcome(
            kind="try_files",
            summary=summary,
            candidates=candidates,
            fallback_uri=fallback_uri,
            fallback_code=fallback_code,
        )

    def _do_static(self, location: Optional[Location]) -> None:
        root = self.root or "(server root)"
        path = self.request.path
        if location and location.kind.value == "" and location.pattern and self.root:
            # alias vs root distinction is captured by which directive set self.root;
            # we present the resolved filesystem path best-effort.
            pass
        resolved = f"{root.rstrip('/')}{path}"
        self.trace.add("content", f"static file serve from root {root!r}")
        self.trace.outcome = StaticOutcome(
            kind="static",
            summary=f"serve static file {resolved} (filesystem not simulated)",
            root=root,
            resolved_path=resolved,
        )

    # ---- filesystem (only with a VirtualFS; see engine/fs.py) ---------------
    #
    # Each rule below was measured against real nginx on an empty fixture root
    # before it was written down; tests/test_fs_outcomes.py pins them.
    #
    #   try_files   a token ending in `/` is a *directory* test, decided by the
    #               configured token, not its value: `$uri/` tests a directory
    #               even for `/spa`, and `$uri` tests a file even for `/`. On a
    #               hit the URI becomes the value (minus that slash) and is
    #               served from the same location -- no re-matching.
    #   fallback    `=code` finishes with that status. `@name` jumps to the
    #               named location with URI and arguments unchanged. A URI is an
    #               internal redirect; its own `?` sets the arguments, and
    #               without one the original arguments are *dropped*.
    #   static      file -> 200; directory -> 301 to the URI plus `/`, query
    #               kept; nothing -> 404.
    #   index       for a URI ending in `/`: the first index file that exists is
    #               an internal redirect (re-matched); none -> 403 if the
    #               directory exists, else 404. A last index name starting with
    #               `/` is redirected to without a check.

    _FS_HANDLERS = ("proxy_pass", "grpc_pass", "uwsgi_pass", "fastcgi_pass", "scgi_pass")
    #: content handlers that answer without consulting the filesystem model
    _FS_OTHER_HANDLERS = frozenset({
        "stub_status", "empty_gif", "memcached_pass", "perl", "js_content",
        "flv", "mp4", "hls", "random_index", "dav_methods", "image_filter",
        "content_by_lua", "content_by_lua_block", "content_by_lua_file",
        "echo", "upload_pass", "push_stream_publisher", "push_stream_subscriber",
        "rtmp_stat", "vod", "nchan_publisher", "nchan_subscriber",
    })
    #: variables whose value is fully known when try_files runs
    _FS_SAFE_VARS = frozenset({"uri", "document_uri", "args", "query_string",
                               "is_args", "host", "server_name"})

    def _fs_content(self, location: Optional[Location]) -> Optional[str]:
        """Resolve a filesystem-dependent outcome, or return None to decline.

        Declining leaves the old behaviour in place -- an unresolved `static`
        or `try_files` outcome -- which the harness skips. Every decline records
        its reason in the trace.
        """
        directives = location.directives if location else []
        try_files = first(directives, "try_files")
        handler = next((d for d in directives if d["directive"] in self._FS_HANDLERS), None)
        if try_files is None and handler is not None:
            return None  # proxied; the filesystem is never consulted
        other = next((d["directive"] for d in directives
                      if d["directive"] in self._FS_OTHER_HANDLERS), None)
        if other is not None:
            self.trace.add("content", f"filesystem outcome not modelled: {other} handles the request")
            return None
        reason = self._fs_unmodelled(location, try_files)
        if reason is None and try_files is not None and handler is not None:
            reason = "try_files alongside a proxy handler"
        if reason is not None:
            self.trace.add("content", f"filesystem outcome not modelled: {reason}")
            return None
        root = self._fs_root(location)
        if try_files is not None:
            return self._fs_try_files([str(a) for a in try_files.get("args", [])],
                                      location, root)
        return self._fs_serve(location, root)

    def _fs_try_files(self, args: list[str], location: Optional[Location],
                      root: str) -> Optional[str]:
        for token in args[:-1]:
            test_dir = token.endswith("/")
            name = token[:-1] if test_dir else token
            value = self.vars.expand(name)
            path = fs_join(root, value)
            hit = self.fs.is_dir(path) if test_dir else self.fs.is_file(path)
            self.trace.add("content",
                           f"try_files {token}: {'directory' if test_dir else 'file'} "
                           f"{path} {'exists' if hit else 'missing'}")
            if hit:
                if value != self.request.path:
                    query = self.request.query
                    self.request = self.request.with_uri(value + ("?" + query if query else ""))
                    self.vars.request = self.request
                return self._fs_serve(location, root)

        fallback = self.vars.expand(args[-1])
        if fallback.startswith("="):
            try:
                code = int(fallback[1:])
            except ValueError:
                return None
            self.trace.add("content", f"try_files: nothing found -> {fallback}")
            self.trace.outcome = ReturnOutcome(
                kind="return", summary=f"HTTP {code} (try_files fallback {fallback})",
                status=code)
            return _TERMINAL
        if fallback.startswith("@"):
            self.trace.add("content", f"try_files: nothing found -> {fallback}")
            self._pending_named = fallback
            return _RESTART
        path, sep, query = fallback.partition("?")
        target = path + ("?" + query if sep and query else "")
        self.trace.steps.append(Step("content",
                                     f"try_files: nothing found -> internal redirect to {target}",
                                     self.request.path, path))
        self._fs_internal_redirect(target)
        return _RESTART

    def _fs_serve(self, location: Optional[Location], root: str) -> str:
        uri = self.request.path
        query = self.request.query
        suffix = "?" + query if query else ""
        if uri.endswith("/"):
            names = self._fs_index_names(location)
            for i, name in enumerate(names):
                if name.startswith("/") and i == len(names) - 1:
                    self.trace.add("content", f"index {name}: final absolute name, internal redirect")
                    self._fs_internal_redirect(name + suffix)
                    return _RESTART
                candidate = uri + name
                if self.fs.is_file(fs_join(root, candidate)):
                    self.trace.add("content", f"index {name}: found, internal redirect to {candidate}")
                    self._fs_internal_redirect(candidate + suffix)
                    return _RESTART
            directory = fs_join(root, uri)
            if self.fs.is_dir(directory):
                self.trace.add("content", f"directory {directory} has no index file; listing is off")
                self.trace.outcome = ReturnOutcome(
                    kind="return", summary=f"HTTP 403 (directory index of {uri} forbidden)",
                    status=403)
            else:
                self.trace.add("content", f"directory {directory} does not exist")
                self.trace.outcome = ReturnOutcome(
                    kind="return", summary=f"HTTP 404 (no directory {directory})", status=404)
            return _TERMINAL

        path = fs_join(root, uri)
        if self.fs.is_file(path):
            self.trace.add("content", f"static file {path}")
            self.trace.outcome = StaticOutcome(
                kind="static", summary=f"serve static file {path}", root=root,
                resolved_path=path)
            return _TERMINAL
        if self.fs.is_dir(path):
            target = (f"{self.request.scheme}://{self.request.host}"
                      f"{redirect_uri(uri)}/{suffix}")
            self._set_redirect(301, target, "content",
                               note=f"{path} is a directory; add the trailing slash")
            return _TERMINAL
        self.trace.add("content", f"static file {path} does not exist")
        self.trace.outcome = ReturnOutcome(
            kind="return", summary=f"HTTP 404 (no file {path})", status=404)
        return _TERMINAL

    def _fs_internal_redirect(self, target: str) -> None:
        self.request = self.request.with_uri(target)
        self.vars.request = self.request
        self.uri_ever_rewritten = True

    def _fs_unmodelled(self, location: Optional[Location], try_files) -> Optional[str]:
        if self.request.method not in ("GET", "HEAD"):
            return f"{self.request.method} reaching a file handler"
        for directives in self._fs_scopes(location):
            node = next((d for d in directives if d["directive"] in ("root", "alias")), None)
            if node is not None:
                if node["directive"] == "alias":
                    return "alias"
                if "$" in str((node.get("args") or [""])[0]):
                    return "root contains variables"
                break
        autoindex = self._fs_inherited(location, "autoindex")
        if autoindex is not None and str((autoindex.get("args") or [""])[0]).lower() == "on":
            return "autoindex on"
        server = self.trace.server.server if self.trace.server else None
        if try_files is None and server is not None and first(server.directives, "try_files"):
            return "server-level try_files"
        if try_files is not None:
            args = [str(a) for a in try_files.get("args", [])]
            if len(args) < 2:
                return "try_files with fewer than two arguments"
            bad = self._fs_unknown_vars(" ".join(args))
            if bad:
                return f"try_files uses ${bad[0]}"
            if any(not self.vars.expand(t.rstrip("/") or t).startswith("/")
                   for t in args[:-1]):
                return "try_files candidate without a leading slash"
        index = self._fs_inherited(location, "index")
        if index is not None and self._fs_unknown_vars(" ".join(map(str, index.get("args", [])))):
            return "index uses variables"
        return None

    def _fs_unknown_vars(self, text: str) -> list[str]:
        out = []
        for m in re.finditer(r"\$\{?([A-Za-z0-9_]+)", text):
            name = m.group(1)
            if (name in self._FS_SAFE_VARS or name.isdigit()
                    or name.startswith(("arg_", "http_"))
                    or name in self.vars.captures or name in self.vars.assigned):
                continue
            out.append(name)
        return out

    def _fs_root(self, location: Optional[Location]) -> str:
        for directives in self._fs_scopes(location):
            node = first(directives, "root")
            if node is not None and node.get("args"):
                return resolve_root(str(node["args"][0]))
        return DEFAULT_ROOT

    def _fs_index_names(self, location: Optional[Location]) -> list[str]:
        node = self._fs_inherited(location, "index")
        if node is None or not node.get("args"):
            return ["index.html"]
        return [str(a) for a in node["args"]]

    def _fs_inherited(self, location: Optional[Location], name: str) -> Optional[dict]:
        for directives in self._fs_scopes(location):
            node = first(directives, name)
            if node is not None:
                return node
        return None

    def _fs_scopes(self, location: Optional[Location]) -> list[list]:
        """Directive lists in scope, innermost first: locations, server, http."""
        scopes = []
        loc = location
        parents = self._fs_parents()
        while loc is not None:
            scopes.append(loc.directives)
            loc = parents.get(id(loc))
        server = self.trace.server.server if self.trace.server else None
        if server is not None:
            scopes.append(server.directives)
        scopes.append(self.config.http_directives)
        return scopes

    def _fs_parents(self) -> dict:
        if self._parent_map is None:
            parents: dict = {}

            def walk(locations, parent):
                for loc in locations:
                    if parent is not None:
                        parents[id(loc)] = parent
                    walk(loc.children, loc)

            for server in self.config.servers:
                walk(server.locations, None)
            self._parent_map = parents
        return self._parent_map

    # ---- limit_except -----------------------------------------------------

    def _limit_except(self, location: Location) -> Optional[str]:
        """`limit_except`: methods it lists pass (GET also allows HEAD). For any
        other method nginx swaps in the block's own configuration as soon as the
        location is chosen (ngx_http_update_location_config), so the location's
        rewrite-phase directives -- `rewrite`, `return`, `set` -- never run, and
        the block's access rules decide. Measured: `return 200` in the location
        does not stop a `deny all` refusing POST.

        A block that starts with `deny all` refuses with 403. Rules that depend on the client
        address or on authentication are not evaluated -- the engine has no
        client -- and the outcome is reported as unmodelled instead of guessed.
        """
        node = next((d for d in location.directives
                     if d.get("directive") == "limit_except"), None)
        if node is None:
            return None
        allowed = {str(a).upper() for a in node.get("args", [])}
        if "GET" in allowed:
            allowed.add("HEAD")
        method = self.request.method.upper()
        if method in allowed:
            return None
        rules = [(d.get("directive"), [str(a) for a in d.get("args", [])])
                 for d in node.get("block") or []]
        if rules and rules[0] == ("deny", ["all"]):
            self.trace.add("access", f"limit_except {' '.join(sorted(allowed))}: "
                                     f"{method} refused by `deny all`")
            self.trace.outcome = ReturnOutcome(
                kind="return", summary=f"HTTP 403 (limit_except refuses {method})",
                status=403)
            return _TERMINAL
        self.trace.add("access", f"limit_except: {method} is held to rules the "
                                 "engine does not evaluate")
        self.trace.outcome = Outcome("unmodelled",
                                     f"limit_except rules for {method} not modelled")
        return _TERMINAL

    # ---- shared directive handlers ----------------------------------------

    def _do_return(self, args: list[str], phase: str) -> None:
        if not args:
            self.trace.outcome = ReturnOutcome(kind="return", summary="return (no args)", status=0)
            return
        first = args[0]
        if re.match(r"^(https?://|\$scheme)", first):
            url = self.vars.expand(first)
            self.trace.add(phase, f"return {url} (implicit 302)")
            self.trace.outcome = ReturnOutcome(
                kind="redirect", summary=f"302 redirect to {url}", status=302, location_header=url
            )
            return
        try:
            status = int(first)
        except ValueError:
            self.trace.outcome = ReturnOutcome(kind="return", summary=f"return {first}", status=0)
            return
        # Unescape before expanding, which is nginx's order: the tokenizer
        # resolves `\n` and `\$` when it reads the file, and the script engine
        # then sees the result.
        rest = (self.vars.expand(unescape_config_string(" ".join(args[1:])))
                if len(args) > 1 else None)
        if status in (301, 302, 303, 307, 308) and rest:
            self.trace.add(phase, f"return {status} {rest}")
            self.trace.outcome = ReturnOutcome(
                kind="redirect", summary=f"{status} redirect to {rest}",
                status=status, location_header=rest,
            )
            return
        if rest and _is_bodyless(status):
            # RFC 9110: 1xx, 204 and 304 carry no body, and nginx drops the text
            # rather than sending it. `return 204 "x"` reaches the client empty.
            self.trace.add(phase, f"return {status} (body dropped: {status} "
                                  "cannot carry one)")
            rest = None
        else:
            self.trace.add(phase, f"return {status}" + (f" {rest!r}" if rest else ""))
        self.trace.outcome = ReturnOutcome(
            kind="return", summary=f"HTTP {status}" + (f" body={rest!r}" if rest else ""),
            status=status, body=rest,
        )

    def _auto_redirect(self, location: Location) -> None:
        # nginx appends the trailing slash and 301-redirects to an absolute URL.
        target = f"{self.request.scheme}://{self.request.host}{location.pattern}"
        if self.request.query:
            target += "?" + self.request.query
        self.trace.add("content", f"auto_redirect: proxy location {location.pattern!r} "
                                   "requested without trailing slash")
        self.trace.outcome = ReturnOutcome(
            kind="redirect", summary=f"301 redirect to {target}",
            status=301, location_header=target,
        )

    def _set_redirect(self, status: int, target: str, phase: str, note: str) -> None:
        self.trace.add(phase, f"{note}: {status} -> {target}")
        self.trace.outcome = ReturnOutcome(
            kind="redirect", summary=f"{status} redirect to {target}",
            status=status, location_header=target,
        )

    def finish_headers(self) -> None:
        """Work out the response headers from the scopes that ended up in force.

        `add_header` is inherited only by a scope that has none of its own: one
        `add_header` in a location discards every header set at server or http
        level, security headers included. Measured on 1.24.0. The headers-more
        module's `more_set_headers` accumulates instead.
        """
        server = self.trace.server_block
        if server is None:
            return
        match = self.trace.location
        chain = []
        if self.trace.locations_visited:
            match = self.trace.locations_visited[-1]
        if match is not None and match.location is not None:
            chain = match.chain or [match.location]
        scopes = [self.config.http_directives, server.directives]
        scopes += [loc.directives for loc in chain]
        added: list = []
        more: list = []
        for scope in scopes:
            here = [n["args"] for n in scope if n["directive"] == "add_header"]
            added = here or added
            more += [n["args"] for n in scope if n["directive"] == "more_set_headers"]
        in_if = [a for d, a in self._if_headers if d == "add_header"]
        added = in_if or added
        more += [a for d, a in self._if_headers if d == "more_set_headers"]
        with self.vars.isolated():
            for args in added + more:
                if len(args) >= 2:
                    value = self.vars.expand(args[1])
                    self.trace.headers_added[args[0]] = value
                    self.trace.header_list.append(
                        (args[0], " ".join([value, *args[2:]])))
                elif args:
                    self.trace.header_list.append((args[0], ""))

    # ---- helpers -----------------------------------------------------------

    def _apply_uri(self, new_target: str, keep_args: bool = True) -> str:
        """Install a rewritten URI.

        nginx appends the current arguments to whatever query the replacement
        sets (``rewrite ^ /n?q=2 last`` on ``?orig=1`` gives ``q=2&orig=1``),
        unless the replacement ends in ``?``, which drops them entirely.
        Measured against 1.28.3.
        """
        self.uri_rewritten = True
        self.uri_ever_rewritten = True
        old = self.request.query if keep_args else ""
        path, sep, query = new_target.partition("?")
        if sep and query and old:
            query = query + "&" + old
        elif not (sep and query):
            query = old
        self.request = self.request.with_uri(path + ("?" + query if query else ""))
        self.vars.request = self.request
        return self.request.uri

    def _resolve_upstream(self, host: str) -> tuple[str, list[str]]:
        name = host.split(":", 1)[0] if ":" in host else host
        up = self.config.upstreams.get(name)
        if up is None:
            up = self.config.upstreams.get(host)
        if up is not None:
            servers = [s.address + (" (down)" if s.down else "") for s in up.servers]
            return up.name, servers
        return host, [host]

    def _collect_root(self, directives: list[dict]) -> None:
        for node in directives:
            if node["directive"] in ("root", "alias"):
                self.root = node.get("args", [self.root])[0]

    def _compile(self, pattern: str) -> Optional[re.Pattern]:
        if pattern not in self._rewrite_cache:
            try:
                self._rewrite_cache[pattern] = compile_pcre(pattern)
            except PcreError as exc:
                self.trace.warnings.append(f"unsupported rewrite regex {pattern!r}: {exc}")
                self._rewrite_cache[pattern] = None  # type: ignore
        return self._rewrite_cache[pattern]


def _merge_slashes(config: Config, server: Server) -> bool:
    """`merge_slashes` for this server (http or server level; default on)."""
    value = "on"
    for node in list(config.http_directives) + list(server.directives):
        if node.get("directive") == "merge_slashes" and node.get("args"):
            value = node["args"][0]
    return value != "off"
