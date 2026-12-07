# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Helpers for the trickiest directives: proxy_pass URI rules and `if`.

Kept separate from the main loop so the footgun logic (trailing-slash /
prefix-substitution) is easy to find and test in isolation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from ..config.pcre import PcreError, compile_pcre
from .variables import Variables

_SCHEME_RE = re.compile(r"^(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*)://")


@dataclass
class ProxyTarget:
    scheme: str
    host: str            # upstream name or literal host[:port]
    uri: str             # URI sent upstream (already prefix-substituted)
    had_uri: bool        # whether proxy_pass specified a URI component
    used_variables: bool
    note: str = ""


def compute_proxy_target(
    value: str,
    request_path: str,
    location_prefix: str,
    is_prefix_location: bool,
    variables: Variables,
) -> ProxyTarget:
    """Resolve ``proxy_pass VALUE`` into the URL sent upstream.

    The rule that bites everyone:

    * ``proxy_pass http://up;``  (no URI)  -> full request URI is forwarded.
    * ``proxy_pass http://up/;`` (has URI) -> the matched *location prefix* is
      replaced by the proxy URI; the remainder of the path is appended.

    With variables in the value, nginx disables prefix substitution: the
    expanded value is used verbatim (full request URI forwarded only if no URI
    component is present).
    """
    used_vars = "$" in value
    expanded = variables.expand(value)

    m = _SCHEME_RE.match(expanded)
    scheme = m.group("scheme") if m else "http"
    rest = expanded[m.end():] if m else expanded

    # Split host[:port] from the URI component.
    slash = rest.find("/")
    if slash == -1:
        host = rest
        proxy_uri = ""
        had_uri = False
    else:
        host = rest[:slash]
        proxy_uri = rest[slash:]
        had_uri = True

    if used_vars:
        # Variable form: no prefix substitution. If a URI was written, use it
        # verbatim; otherwise forward the full (current) request URI.
        uri = proxy_uri if had_uri else request_path
        return ProxyTarget(scheme, host, uri, had_uri, True,
                           note="variables in proxy_pass disable prefix substitution")

    if not had_uri:
        # No URI: caller forwards the original (or rewritten) request URI.
        return ProxyTarget(scheme, host, request_path, False, False,
                           note="no URI in proxy_pass -> request URI forwarded unchanged")

    if is_prefix_location and request_path.startswith(location_prefix):
        remainder = request_path[len(location_prefix):]
        # nginx concatenates proxy_uri + remainder verbatim -- EXCEPT the
        # degenerate `proxy_pass http://up/;` (proxy_uri == "/"), which is the
        # "replace the prefix with root" case and does not double the slash:
        #   `/v1` + `/api/` on `/v1/x` -> `/api//x`  (plain concat)
        #   `/img` + `/`     on `/img/x` -> `/x`     (root, merged)
        #
        # The junction collapses *every* leading slash of the remainder, not
        # just one. A remainder normally has at most a single leading slash
        # because the request URI was normalized before matching -- but a
        # `rewrite` runs after normalization and can reintroduce doubles
        # (`rewrite ^/a(.*)$ /x/$1` on `/a/p` yields `/x//p`), and nginx does
        # not re-normalize after a rewrite. Ground-truthed against nginx 1.28.3:
        # remainders `/p`, `//p` and `///p` all forward as `/p`.
        if proxy_uri == "/":
            uri = "/" + remainder.lstrip("/")
        else:
            uri = proxy_uri + remainder
        return ProxyTarget(scheme, host, uri, True, False,
                           note=f"location prefix {location_prefix!r} replaced by {proxy_uri!r}")

    # Regex location with a URI: nginx forwards the proxy URI as written
    # (no remainder to substitute).
    return ProxyTarget(scheme, host, proxy_uri, True, False,
                       note="non-prefix location: proxy URI used as written")


# ---- if () conditions ------------------------------------------------------


class Cond:
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"   # depends on filesystem / unsupported operator


def eval_condition(args: list[str], variables: Variables):
    """Evaluate an `if` condition. Returns (Cond, optional regex match, desc)."""
    if not args:
        return Cond.FALSE, None, "empty condition"

    # Filesystem tests can't be simulated without a real root.
    if args[0] in ("-f", "-d", "-e", "-x", "!-f", "!-d", "!-e", "!-x"):
        return Cond.UNKNOWN, None, f"filesystem test {' '.join(args)} (not simulated)"

    if len(args) == 1:
        val = variables.expand(args[0])
        truthy = val not in ("", "0")
        return (Cond.TRUE if truthy else Cond.FALSE), None, f"{args[0]}={val!r}"

    if len(args) >= 3:
        left = variables.expand(args[0])
        op = args[1]
        right = " ".join(args[2:])
        if op == "=":
            right_v = variables.expand(right)
            return (Cond.TRUE if left == right_v else Cond.FALSE), None, f"{left!r} = {right_v!r}"
        if op == "!=":
            right_v = variables.expand(right)
            return (Cond.TRUE if left != right_v else Cond.FALSE), None, f"{left!r} != {right_v!r}"
        if op in ("~", "~*", "!~", "!~*"):
            negate = op.startswith("!")
            try:
                pat = compile_pcre(right, op.endswith("*"))
            except PcreError:
                return Cond.UNKNOWN, None, f"unsupported regex {right!r}"
            match = pat.search(left)
            hit = bool(match)
            result = (hit != negate)
            return (
                Cond.TRUE if result else Cond.FALSE,
                match if (hit and not negate) else None,
                f"{left!r} {op} {right!r}",
            )
    return Cond.UNKNOWN, None, f"unsupported condition {' '.join(args)}"
