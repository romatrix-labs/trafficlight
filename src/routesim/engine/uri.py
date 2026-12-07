# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""URI normalization, mirroring nginx's `ngx_http_parse_complex_uri`.

Before matching a location, nginx transforms the request path:

1. **percent-decode** every ``%XX`` (so ``%2E``->``.``, ``%2F``->``/``,
   ``%69``->``i``); malformed ``%`` or a decoded NUL is a 400.
2. **merge** consecutive slashes (``merge_slashes on`` is the default).
3. **resolve** ``.`` and ``..`` path segments; a ``..`` that escapes the root
   is a 400.

The result is what location matching, ``$uri``, ``rewrite``, and ``try_files``
all see -- which is why ``/api/../admin`` reaches ``/admin`` and ``/x%2Ephp``
hits the ``\\.php$`` handler. Ground-truthed against nginx 1.28 via the
differential harness.
"""

from __future__ import annotations

from typing import Optional


def percent_decode(path: str) -> Optional[str]:
    """Decode %XX byte-wise. Returns None on malformed escaping or a NUL byte."""
    out: list[str] = []
    i = 0
    n = len(path)
    while i < n:
        c = path[i]
        if c == "%":
            hexd = path[i + 1:i + 3]
            if len(hexd) != 2 or not _is_hex(hexd):
                return None
            code = int(hexd, 16)
            if code == 0:
                return None  # nginx rejects %00
            out.append(chr(code))
            i += 3
        else:
            out.append(c)
            i += 1
    return "".join(out)


def normalize(path: str, merge_slashes: bool = True) -> tuple[Optional[str], str]:
    """Return (normalized_path, reason).

    normalized_path is None if the URI is invalid (caller should emit 400);
    `reason` is a short human description of what happened (for the trace).
    """
    decoded = percent_decode(path)
    if decoded is None:
        return None, "invalid percent-encoding"
    if not decoded.startswith("/"):
        decoded = "/" + decoded

    trailing = decoded.endswith(("/", "/.", "/..")) or decoded in (".", "..")
    stack: list[str] = []
    for seg in decoded.split("/")[1:]:
        if seg == "." or (seg == "" and merge_slashes):
            continue  # drop single-dot; merge slashes unless `merge_slashes off`
        if seg == "..":
            if not stack:
                return None, "path traversal above root"
            stack.pop()
        else:
            stack.append(seg)

    normalized = "/" + "/".join(stack)
    if trailing and not normalized.endswith("/"):
        normalized += "/"

    changed = normalized != path
    reason = "normalized" if changed else "already normal"
    return normalized, reason


#: Escapes nginx's configuration tokenizer resolves, measured against 1.28.3.
#: An escape outside this set keeps its backslash: `"a\\xb"` reaches the client
#: as `a\\xb`, and `"a\\0b"` as `a\\0b`.
_CONFIG_ESCAPES = {'"': '"', "'": "'", "\\": "\\",
                   "n": "\n", "r": "\r", "t": "\t", "$": "$"}


def unescape_config_string(value: str) -> str:
    """Resolve the escapes nginx resolves when it reads a configuration token.

    `return 200 "ok\\n"` sends a newline, not a backslash and an `n` -- crossplane
    hands back the raw two characters, so without this the predicted body differs
    from what nginx actually serves. Measured, not inferred:

        "ok\\n"    -> ok<LF>          "a\\tb"  -> a<TAB>b
        "a\\"b"    -> a"b             "a\\\\b"  -> a\\b
        "a\\xb"    -> a\\xb           "a\\0b"  -> a\\0b   (unknown: backslash kept)

    `\\$` resolves to `$` here, which is then read as the start of a variable --
    the same thing nginx does, and why `return 200 "a\\$b"` makes it refuse to
    start with `unknown "b" variable` rather than printing a dollar sign.

    Deliberately **not** applied to every token. nginx unescapes at tokenize
    time, before it knows a directive's meaning, but crossplane has already
    discarded whether a token was quoted -- and applying this blindly would
    corrupt regex patterns that legitimately contain `\\t` or `\\$`. It is used
    where a literal string is emitted to the client.
    """
    if "\\" not in value:
        return value
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            nxt = value[i + 1]
            if nxt in _CONFIG_ESCAPES:
                out.append(_CONFIG_ESCAPES[nxt])
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


#: Characters nginx escapes when it writes a URI into a `Location` header.
#: Everything else survives decoding as a literal, which is why `%2F` comes out
#: as `/` but `%20` stays `%20`.
_HEADER_UNSAFE = set(' "<>\\^`{|}\x7f') | {chr(c) for c in range(0x20)}


def redirect_uri(uri: str) -> str:
    """Percent-decode a URI for a `Location` header, then re-escape what must be.

    The rule for a rewrite to an absolute URL, measured against nginx 1.28.3:

        /a%2Eb      -> /a.b        decoded
        /a%2Fb      -> /a/b        decoded, even though `/` is a delimiter
        /a%41b      -> /aAb
        /a%20b      -> /a%20b      space is re-escaped
        /a//b       -> /a//b       no slash merging
        /a/./b      -> /a/./b      no dot-segment resolution
        /a%2e%2e/b  -> /a../b      decoded, and still not resolved

    So it is neither `$request_uri` (raw, `%2E` intact) nor `$uri` (normalized,
    `//` merged). It is the decoded form with header-unsafe bytes put back --
    a third thing, which is why it had to be measured rather than assumed.
    """
    decoded = percent_decode(uri)
    if decoded is None:
        return uri
    return "".join(
        f"%{ord(ch):02X}" if ch in _HEADER_UNSAFE else ch for ch in decoded
    )


def collapse_leading_slashes(uri: str) -> str:
    """Collapse a leading run of slashes to one, leaving the rest verbatim.

    This is *not* normalization. It is the one transformation nginx applies to
    the URI it forwards under a no-URI ``proxy_pass`` (the raw-forwarding
    regime), and it was established by measurement against nginx 1.28.3 rather
    than inferred:

        //a//b     -> /a//b      leading run collapsed, interior kept
        ///a//b    -> /a//b
        //         -> /
        /a//b      -> /a//b      untouched
        //a/./b    -> /a/./b     dot segment survives -- so this is not a
                                 fallback to the normalized URI, which would
                                 have produced /a/b
        //%2Fa     -> /%2Fa      no percent-decoding either

    ``$request_uri`` is a different field and is *not* subject to this: a
    request for ``//a//b`` reports ``//a//b`` there. Applying this to both was
    the tempting wrong fix.
    """
    if not uri.startswith("//"):
        return uri
    return "/" + uri.lstrip("/")


def _is_hex(s: str) -> bool:
    try:
        int(s, 16)
        return True
    except ValueError:
        return False
