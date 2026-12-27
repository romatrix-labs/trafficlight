# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Best-effort synthesis of a concrete path that matches an nginx regex.

Audit works by *probing* the real matching engine with representative paths, so
we need example strings. A full regex-to-string generator is overkill; a small
heuristic that covers the shapes that actually appear in nginx configs
(`\\.(php|html)$`, `^/api/v\\d+/`, `\\.(jpe?g|png)$`, ...) is plenty. Every
candidate is verified against the real pattern before we trust it.
"""

from __future__ import annotations

import re

from ..config.pcre import PcreError, compile_pcre
from typing import Optional


def synthesize(pattern: str) -> Optional[str]:
    """Return a string that matches `pattern`, or None if we can't build one."""
    body = pattern
    if body.startswith("^"):
        body = body[1:]
    if body.endswith("$"):
        body = body[:-1]
    try:
        out = _emit(body)
    except _Unsupported:
        return None
    # Verify against the *original* pattern (with anchors) using search.
    try:
        rx = compile_pcre(pattern)
        if rx.search(out):
            return out
        if rx.search("/" + out):
            return "/" + out
    except PcreError:
        return None
    return None


def synthesize_all(pattern: str, limit: int = 32) -> list[str]:
    """Strings matching `pattern`, one for each alternative it offers.

    `synthesize` always takes the first branch, so for `^/(a|b|admin)` it says
    nothing about `/admin`. Here each group is varied in turn while the others
    keep their first branch; every result is checked against its own variant.
    """
    bodies = [pattern]
    anchored = pattern[1:] if pattern.startswith("^") else pattern
    try:
        top = _split_top_alt(anchored)
        if len(top) > 1:
            bodies += [("^" if pattern.startswith("^") else "") + t for t in top]
        else:
            i = 0
            while i < len(pattern) and len(bodies) < limit:
                if pattern[i] == "\\":
                    i += 2
                    continue
                if pattern[i] == "(":
                    j = _matching_paren(pattern, i)
                    inner = pattern[i + 1:j]
                    if not re.match(r"^\?(?:[=!]|<[=!])", inner):
                        inner = re.sub(r"^\?(?::|P?<[^>]+>)", "", inner)
                        for alt in _split_top_alt(inner)[1:]:
                            alt = alt[:-1] if alt.endswith("$") else alt
                            bodies.append(pattern[:i] + "(" + alt + ")" + pattern[j + 1:])
                i += 1
    except _Unsupported:
        pass
    out = []
    for body in bodies[:limit]:
        sample = synthesize(body)
        if sample is not None and sample not in out:
            out.append(sample)
    return out


class _Unsupported(Exception):
    pass


def _emit(body: str) -> str:
    out: list[str] = []
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        nxt = body[i + 1] if i + 1 < n else ""
        # Quantifier following the previous atom -- our atoms already emit once,
        # so `*`/`?` mean "zero or more/optional": just drop them.
        if c in "*?":
            i += 1
            continue
        if c == "+":
            i += 1
            continue
        if c == "\\":
            out.append(_escape(nxt))
            i += 2
            continue
        if c == "[":
            j = body.find("]", i + 1)
            if j == -1:
                raise _Unsupported()
            out.append(_char_class(body[i + 1:j]))
            i = j + 1
            continue
        if c == "(":
            j = _matching_paren(body, i)
            inner = body[i + 1:j]
            # strip a leading non-capturing / named prefix like `?:` or `?P<x>`
            inner = re.sub(r"^\?:", "", inner)
            inner = re.sub(r"^\?P?<[^>]+>", "", inner)
            first_alt = _split_top_alt(inner)[0]
            out.append(_emit(first_alt))
            i = j + 1
            continue
        if c == "{":
            j = body.find("}", i)
            if j == -1:
                raise _Unsupported()
            i = j + 1  # quantifier -> atom already emitted once
            continue
        if c == ".":
            out.append("a")
            i += 1
            continue
        if c in "|":
            # Top-level alternation reached without parens: take what we have.
            break
        out.append(c)
        i += 1
    return "".join(out)


def _escape(ch: str) -> str:
    return {"d": "1", "w": "a", "s": "-", ".": ".", "/": "/", "-": "-"}.get(ch, ch)


def _char_class(spec: str) -> str:
    if spec.startswith("^"):
        return "z"  # negated class: any char not listed; 'z' usually works
    m = re.match(r"^(.)-(.)", spec)
    if m:
        return m.group(1)
    return spec[0] if spec else "a"


def _matching_paren(s: str, start: int) -> int:
    depth = 0
    for k in range(start, len(s)):
        if s[k] == "(":
            depth += 1
        elif s[k] == ")":
            depth -= 1
            if depth == 0:
                return k
    raise _Unsupported()


def _split_top_alt(s: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "|" and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts or [""]
