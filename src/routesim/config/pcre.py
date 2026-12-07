# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Compile nginx (PCRE2) regular expressions with Python's ``re``.

nginx hands every ``location ~``, ``rewrite``, ``if (... ~ ...)``, ``map ~``
and ``server_name ~`` pattern to PCRE2. Python's ``re`` reads most of PCRE the
same way, but not all of it, and the differences are not cosmetic: before this
module, ``(?<name>...)`` -- the named-capture form nginx's own documentation
uses -- raised ``re.error``, so every location, server name, map entry and
rewrite written that way was silently dropped.

:func:`compile_pcre` rewrites the PCRE-only syntax into its Python equivalent
and compiles the result with ``re.ASCII``. nginx does not enable PCRE2's UTF or
UCP modes, so ``\\w``, ``\\d``, ``\\s`` and case-folding are ASCII-only there.

Two kinds of failure are kept apart, because they mean different things:

* :class:`PcreSyntaxError` -- PCRE2 itself would reject the pattern, so nginx
  refuses to start (``pcre2_compile() failed``). Callers report it as a
  config error.
* :class:`PcreUnsupported` -- valid PCRE2 that Python cannot express (for
  example recursion or variable-width look-behind). Callers fall back and
  warn, as before.
"""

from __future__ import annotations

import functools
import re
import sys

__all__ = ["compile_pcre", "translate", "PcreSyntaxError", "PcreUnsupported", "PcreError"]


class PcreError(ValueError):
    """Base class: the pattern could not be compiled."""


class PcreSyntaxError(PcreError):
    """PCRE2 would reject this pattern too; nginx will not load the config."""


class PcreUnsupported(PcreError):
    """Valid PCRE2 that Python's ``re`` has no equivalent for."""


_POSIX_CLASSES = {
    "alnum": "a-zA-Z0-9",
    "alpha": "a-zA-Z",
    "ascii": "\\x00-\\x7f",
    "blank": " \\t",
    "cntrl": "\\x00-\\x1f\\x7f",
    "digit": "0-9",
    "graph": "\\x21-\\x7e",
    "lower": "a-z",
    "print": "\\x20-\\x7e",
    "punct": "!-/:-@\\[-`{-~",
    "space": " \\t\\n\\r\\f\\v",
    "upper": "A-Z",
    "word": "a-zA-Z0-9_",
    "xdigit": "0-9A-Fa-f",
}

_NEEDS_311 = re.compile(r"(?<!\\)(?:[*+?}]\+|\(\?>)")

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

#: messages from Python's ``re`` that describe patterns PCRE2 rejects as well
_SYNTAX_MESSAGES = (
    "missing ), unterminated subpattern",
    "unbalanced parenthesis",
    "unterminated character set",
    "nothing to repeat",
    "multiple repeat",
    "bad character range",
    "redefinition of group name",
    "unknown group name",
    "invalid group reference",
    "min repeat greater than max repeat",
    "missing group name",
    "bad character in group name",
    "missing >, unterminated name",
    "missing :",
    "unterminated comment",
    "missing ), unterminated comment",
    "the repetition number is too large",
    "bad escape",
)


def _control_escape(ch: str) -> str:
    return "\\x%02x" % (ord(ch.upper()) ^ 0x40)


def translate(pattern: str) -> str:
    """Rewrite PCRE2-only syntax into Python ``re`` syntax.

    Raises :class:`PcreUnsupported` for constructs with no Python equivalent
    and :class:`PcreSyntaxError` for ones PCRE2 itself would reject.
    """
    out: list[str] = []
    i, n = 0, len(pattern)
    in_class = False
    class_start = 0
    # One frame per open group: the option scopes ``(?i)`` opened inside it,
    # which PCRE applies to the rest of that group (all later alternatives
    # included). Python only allows scoped flags, so each becomes ``(?i:``
    # closed at ``|`` (and reopened after it) and at the group's ``)``.
    frames: list[list[str]] = [[]]

    while i < n:
        c = pattern[i]

        if c == "\\":
            if i + 1 >= n:
                raise PcreSyntaxError("\\ at end of pattern")
            e = pattern[i + 1]
            if e == "Q":
                end = pattern.find("\\E", i + 2)
                literal = pattern[i + 2:] if end < 0 else pattern[i + 2:end]
                esc = "".join("\\" + ch if not ch.isalnum() else ch for ch in literal)
                out.append(esc)
                i = n if end < 0 else end + 2
                continue
            if e == "E":  # stray \E is ignored by PCRE
                i += 2
                continue
            if e in "kg" and i + 2 < n and pattern[i + 2] in "<'{":
                close = {"<": ">", "'": "'", "{": "}"}[pattern[i + 2]]
                end = pattern.find(close, i + 3)
                if end < 0:
                    raise PcreSyntaxError(f"unterminated \\{e} reference")
                ref = pattern[i + 3:end]
                if ref.lstrip("-+").isdigit():
                    if not ref.isdigit():
                        raise PcreUnsupported("relative back-reference")
                    out.append(f"(?:\\{int(ref)})")
                elif e == "g" and pattern[i + 2] in "<'":
                    raise PcreUnsupported("subroutine call")
                else:
                    out.append(f"(?P={ref})")
                i = end + 1
                continue
            if e == "g" and i + 2 < n and (pattern[i + 2].isdigit() or pattern[i + 2] in "-+"):
                m = re.match(r"[-+]?\d+", pattern[i + 2:])
                ref = m.group(0)
                if not ref.isdigit():
                    raise PcreUnsupported("relative back-reference")
                out.append(f"(?:\\{int(ref)})")
                i += 2 + len(ref)
                continue
            if e == "x" and i + 2 < n and pattern[i + 2] == "{":
                end = pattern.find("}", i + 3)
                if end < 0:
                    raise PcreSyntaxError("unterminated \\x{")
                cp = int(pattern[i + 3:end] or "0", 16)
                if cp > 0xFF:
                    raise PcreSyntaxError("character code point value in \\x{} is too large")
                out.append("\\x%02x" % cp)
                i = end + 1
                continue
            if e == "o" and i + 2 < n and pattern[i + 2] == "{":
                end = pattern.find("}", i + 3)
                if end < 0:
                    raise PcreSyntaxError("unterminated \\o{")
                out.append("\\x%02x" % (int(pattern[i + 3:end], 8) & 0xFF))
                i = end + 1
                continue
            if e == "c":
                if i + 2 >= n:
                    raise PcreSyntaxError("\\c at end of pattern")
                out.append(_control_escape(pattern[i + 2]))
                i += 3
                continue
            if e == "e":
                out.append("\\x1b")
            elif e == "h":
                out.append(" \\t" if in_class else "[ \\t]")
            elif e == "H":
                if in_class:
                    raise PcreUnsupported("\\H inside a character class")
                out.append("[^ \\t]")
            elif e == "v":
                out.append("\\n\\x0b\\f\\r" if in_class else "[\\n\\x0b\\f\\r]")
            elif e == "V":
                if in_class:
                    raise PcreUnsupported("\\V inside a character class")
                out.append("[^\\n\\x0b\\f\\r]")
            elif e == "R" and not in_class:
                out.append("(?:\\r\\n|[\\n\\x0b\\f\\r])")
            elif e == "N" and not in_class:
                out.append("[^\\n]")
            elif e == "z" and not in_class:
                out.append("\\Z")
            elif e == "Z" and not in_class:
                out.append("(?=\\n?\\Z)")
            elif e in "KXCpPGRN" or (e in "zZ" and in_class):
                raise PcreUnsupported(f"\\{e}")
            elif e == "a":
                out.append("\\x07")
            else:
                out.append("\\" + e)
            i += 2
            continue

        if in_class:
            if c == "[" and pattern.startswith("[:", i):
                end = pattern.find(":]", i + 2)
                if end > 0:
                    name = pattern[i + 2:end]
                    negated = name.startswith("^")
                    if negated:
                        raise PcreUnsupported("negated POSIX class")
                    if name not in _POSIX_CLASSES:
                        raise PcreSyntaxError(f"unknown POSIX class name {name!r}")
                    out.append(_POSIX_CLASSES[name])
                    i = end + 2
                    continue
            if c == "[":
                out.append("\\[")
                i += 1
                continue
            if c == "]" and i > class_start:
                in_class = False
                out.append("]")
                i += 1
                continue
            out.append(c)
            i += 1
            continue

        if c == "[":
            in_class = True
            out.append("[")
            i += 1
            if i < n and pattern[i] == "^":
                out.append("^")
                i += 1
            # a ']' straight after '[' or '[^' is a literal in PCRE
            if i < n and pattern[i] == "]":
                out.append("\\]")
                i += 1
            class_start = i
            continue

        if c == "(" and pattern.startswith("(*", i):
            raise PcreUnsupported("PCRE verb or option setting (*...)")

        if c == "(" and pattern.startswith("(?", i):
            rest = pattern[i + 2:]
            if rest.startswith("#"):  # (?# comment)
                end = pattern.find(")", i)
                if end < 0:
                    raise PcreSyntaxError("missing ) after (?# comment")
                i = end + 1
                continue
            if rest.startswith("<") and not rest.startswith(("<=", "<!")):
                m = _NAME.match(rest, 1)
                if not m or not rest.startswith(">", m.end()):
                    raise PcreSyntaxError("bad named group")
                out.append(f"(?P<{m.group(0)}>")
                frames.append([])
                i += 2 + m.end() + 1
                continue
            if rest.startswith("'"):
                m = _NAME.match(rest, 1)
                if not m or not rest.startswith("'", m.end()):
                    raise PcreSyntaxError("bad named group")
                out.append(f"(?P<{m.group(0)}>")
                frames.append([])
                i += 2 + m.end() + 1
                continue
            if rest.startswith("P>") or rest.startswith("&") or rest.startswith("R") \
                    or (rest[:1].isdigit()) or rest[:1] in "+-" and rest[1:2].isdigit():
                raise PcreUnsupported("recursion or subroutine call")
            if rest.startswith("|"):
                raise PcreUnsupported("branch-reset group")
            if rest.startswith("("):
                raise PcreUnsupported("conditional group")
            m = re.match(r"([imsxnJU]*)(?:-([imsxnJU]*))?([:)])", rest)
            if m and (m.group(1) or m.group(2) is not None):
                on, off = m.group(1), m.group(2) or ""
                if set(on + off) - set("imsx"):
                    raise PcreUnsupported("inline option other than i, m, s, x")
                if m.group(3) == ")":
                    opener = "(?" + on + ("-" + off if off else "") + ":"
                    out.append(opener)
                    frames[-1].append(opener)
                    i += 2 + m.end()
                    continue
                out.append(pattern[i:i + 2 + m.end()])
                frames.append([])
                i += 2 + m.end()
                continue

        if c == "(":
            frames.append([])
        elif c == ")":
            if len(frames) == 1:
                raise PcreSyntaxError("unmatched closing parenthesis")
            out.append(")" * len(frames.pop()))
        elif c == "|":
            scopes = frames[-1]
            out.append(")" * len(scopes) + "|" + "".join(scopes))
            i += 1
            continue

        out.append(c)
        i += 1

    if len(frames) > 1:
        raise PcreSyntaxError("missing closing parenthesis")
    out.append(")" * len(frames[0]))
    if in_class:
        raise PcreSyntaxError("missing terminating ] for character class")
    return "".join(out)


@functools.lru_cache(maxsize=4096)
def compile_pcre(pattern: str, ignore_case: bool = False) -> re.Pattern:
    """Compile an nginx regex the way PCRE2 would read it.

    Raises :class:`PcreSyntaxError` when nginx would refuse the pattern and
    :class:`PcreUnsupported` when Python cannot express a valid one.
    """
    flags = re.ASCII | (re.IGNORECASE if ignore_case else 0)
    translated = translate(pattern)
    if sys.version_info < (3, 11) and _NEEDS_311.search(translated):
        # Possessive quantifiers and atomic groups arrived in Python 3.11;
        # 3.10 reports them as "multiple repeat", which would wrongly read as
        # a pattern nginx refuses.
        raise PcreUnsupported("possessive quantifier or atomic group (needs Python 3.11+)")
    try:
        return re.compile(translated, flags)
    except re.error as exc:
        msg = str(exc)
        if any(s in msg for s in _SYNTAX_MESSAGES):
            raise PcreSyntaxError(msg) from None
        raise PcreUnsupported(msg) from None
