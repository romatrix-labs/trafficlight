# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""The incoming HTTP request, plus a small parser for the CLI's `-r` string.

The CLI accepts a curl-ish shorthand so incidents can be reproduced by pasting
roughly what you'd type at the shell::

    GET /api/v2/users -H "Host: api.example.com"
    /checkout --https -H Host:shop.example.com
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field


@dataclass
class Request:
    method: str = "GET"
    uri: str = "/"          # path + query exactly as it arrives on the wire
    headers: dict[str, str] = field(default_factory=dict)
    scheme: str = "http"
    port: int = 80
    # Set once when constructed so the engine and header lookups stay in sync.
    _lower_headers: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self._lower_headers = {k.lower(): v for k, v in self.headers.items()}

    @property
    def path(self) -> str:
        # A request target is origin-form (`/path?query`), NOT a URL: a leading
        # `//` is two path slashes, not an authority. Split only on ? and #.
        p = self.uri.split("#", 1)[0].split("?", 1)[0]
        return p or "/"

    @property
    def query(self) -> str:
        after = self.uri.split("#", 1)[0]
        return after.split("?", 1)[1] if "?" in after else ""

    @property
    def host(self) -> str:
        # Host header without an optional :port suffix, lowercased -- this is
        # what server_name is matched against.
        raw = self.header("host", "")
        host = raw.split(":", 1)[0].strip().lower()
        return host

    def header(self, name: str, default: str = "") -> str:
        return self._lower_headers.get(name.lower(), default)

    def with_uri(self, uri: str) -> "Request":
        return Request(
            method=self.method,
            uri=uri,
            headers=dict(self.headers),
            scheme=self.scheme,
            port=self.port,
        )


class RequestSpecError(ValueError):
    """The request shorthand does not describe a request nginx would accept."""


def parse_request(spec: str) -> Request:
    """Parse the CLI shorthand into a :class:`Request`.

    Raises :class:`RequestSpecError` rather than guessing: an empty spec (an
    unset variable in a CI script) or ``GET users`` used to be simulated as
    ``GET /`` or as a path nginx answers with 400, and reported as routed.
    """
    if not spec.strip():
        raise RequestSpecError("empty request; expected e.g. \"GET /path -H Host:example.com\"")
    try:
        tokens = shlex.split(spec)
    except ValueError as exc:
        raise RequestSpecError(f"cannot parse request {spec!r}: {exc}") from None
    method = "GET"
    uri = "/"
    headers: dict[str, str] = {}
    scheme = "http"
    port: int | None = None

    positional: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-H", "--header"):
            i += 1
            if i >= len(tokens):
                raise RequestSpecError("-H needs a header, e.g. -H Host:example.com")
            _add_header(headers, tokens[i])
        elif tok.startswith("-H") and len(tok) > 2:
            _add_header(headers, tok[2:])
        elif tok in ("--https",):
            scheme = "https"
        elif tok in ("--http",):
            scheme = "http"
        elif tok in ("-X", "--method"):
            i += 1
            if i < len(tokens):
                method = tokens[i].upper()
        elif tok in ("--port",):
            i += 1
            if i >= len(tokens) or not tokens[i].isdigit() or not 1 <= int(tokens[i]) <= 65535:
                raise RequestSpecError("--port needs a number from 1 to 65535")
            port = int(tokens[i])
        else:
            positional.append(tok)
        i += 1

    if positional:
        if len(positional) >= 2 and positional[0].isalpha():
            method = positional[0].upper()
            uri = positional[1]
        else:
            uri = positional[0]

    if not (uri.startswith("/") or uri.lower().startswith(("http://", "https://"))):
        raise RequestSpecError(
            f"request target {uri!r} must start with / (or be an absolute "
            "http:// URL); nginx answers anything else with 400")
    if not re.fullmatch(r"[A-Z_]+", method):
        raise RequestSpecError(f"invalid method {method!r}")
    if port is None:
        port = 443 if scheme == "https" else 80
    return Request(method=method, uri=uri, headers=headers, scheme=scheme, port=port)


def _add_header(headers: dict[str, str], raw: str) -> None:
    if ":" not in raw:
        raise RequestSpecError(f"header {raw!r} has no ':'; expected Name:value")
    name, _, value = raw.partition(":")
    headers[name.strip()] = value.strip()
