# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Turn an nginx.conf into a normalized :class:`Config` via crossplane.

We do *not* hand-roll a tokenizer -- crossplane is nginx's own parser and
handles the grimy corners (quoting, line continuations, includes). Our job
starts at the JSON AST.
"""

from __future__ import annotations

import os
import re
import tempfile

import crossplane

from .pcre import PcreError, PcreSyntaxError
from .model import (
    Config,
    Listen,
    Location,
    LocationKind,
    Refusal,
    MapBlock,
    MapEntry,
    Server,
    Upstream,
    UpstreamServer,
)

_MODIFIERS = {"=", "^~", "~", "~*"}


class ConfigError(Exception):
    """Raised when crossplane cannot parse the config at all."""


def load_file(path: str) -> Config:
    payload = crossplane.parse(path, combine=True, comments=False)
    if payload.get("status") != "ok":
        errors = payload.get("errors", [])
        msg = "; ".join(f"{e.get('file')}:{e.get('line')} {e.get('error')}" for e in errors)
        raise ConfigError(msg or "crossplane failed to parse config")
    # With combine=True the first config entry holds the fully-included tree.
    parsed = payload["config"][0]["parsed"]
    refusals: list[Refusal] = []
    with open(path, "rb") as fh:
        if fh.read(3) == b"\xef\xbb\xbf":
            refusals.append(Refusal(
                "bom", 1, "the file starts with a UTF-8 byte-order mark, which "
                "nginx reads as part of the first directive"))
    _validate(parsed, refusals)
    cfg = _build(parsed)
    cfg.refusals[:0] = refusals
    return cfg


#: nginx's configuration parser refuses any single token this long.
_MAX_TOKEN = 4094


def _validate(nodes: list[dict], out: list[Refusal]) -> None:
    """Reject configs that nginx itself refuses to load.

    Simulating a config nginx would not start with produces confident answers
    about traffic that can never flow, and lets a broken change pass CI. Every
    rule here was checked against ``nginx -t`` (1.28.3); see
    tests/test_config_validation.py.
    """
    seen: dict[str, int] = {}
    for node in nodes:
        d = node.get("directive", "")
        args = node.get("args", [])
        line = node.get("line", 0)
        for a in args:
            if len(a) > _MAX_TOKEN:
                out.append(Refusal("token", line, f"a {len(a)}-character parameter to "
                                   f"{d!r} is longer than nginx accepts (\"too long parameter\")"))
        if d == "location" and args:
            if args[0] in ("=", "^~") and len(args) > 1:
                key = ("=" if args[0] == "=" else "") + args[1]
            elif args[0] in ("~", "~*") or args[0].startswith("@"):
                key = None   # nginx allows duplicate regex and named locations
            else:
                key = args[0]
            if key is not None:
                if key in seen:
                    out.append(Refusal(
                        "duplicate-location", line,
                        f"duplicate location {key.lstrip('=')!r} "
                        f"(first defined on line {seen[key]})"))
                else:
                    seen[key] = line
        elif d == "return":
            msg = _check_return(args)
            if msg:
                out.append(Refusal("return", line, msg))
        elif d == "listen" and args:
            msg = _check_listen(args[0])
            if msg:
                out.append(Refusal("listen", line, msg))
        elif d == "upstream" and not any(
            c.get("directive") == "server" for c in node.get("block", [])
        ):
            out.append(Refusal("upstream", line, f"upstream {(args or ['?'])[0]!r} "
                               "has no servers inside it"))
        if "block" in node:
            _validate(node["block"], out)


def _check_return(args: list[str]) -> str:
    if not args or len(args) > 2:
        return f"\"return\" takes 1 or 2 arguments, not {len(args)}"
    code = args[0]
    if code.isdigit():
        return f"invalid return code {code!r}" if int(code) > 999 else ""
    if len(args) == 1 and (code.startswith(("http://", "https://")) or code.startswith("$")):
        return ""   # `return URL;` -- a 302 redirect
    return f"invalid return code {code!r}"


def _check_listen(spec: str) -> str:
    if spec.startswith("unix:"):
        return ""
    m = re.match(r"^\[[^\]]*\](?::(.*))?$", spec)
    if m:
        port = m.group(1)
    elif ":" in spec:
        port = spec.rpartition(":")[2]
    elif spec.isdigit():
        port = spec
    else:
        return ""   # bare address, port 80
    if port is None:
        return ""
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        return f"invalid port in {spec!r} of the \"listen\" directive"
    return ""


def load_string(text: str) -> Config:
    """Parse a config given as a string (used heavily by tests)."""
    with tempfile.NamedTemporaryFile(
        "w", suffix=".conf", delete=False, encoding="utf-8"
    ) as fh:
        fh.write(text)
        tmp = fh.name
    try:
        return load_file(tmp)
    finally:
        os.unlink(tmp)


def _build(parsed: list[dict]) -> Config:
    cfg = Config()
    # Walk to the http {} block; also tolerate directives placed at top level
    # (some harvested configs are fragments without the http wrapper).
    http_block = _find_http(parsed)
    if http_block is None:
        http_block = parsed
    for node in http_block:
        directive = node["directive"]
        if directive == "server":
            cfg.servers.append(_build_server(node, cfg))
        elif directive == "upstream":
            up = _build_upstream(node)
            cfg.upstreams[up.name] = up
        elif directive == "map":
            cfg.maps.append(_build_map(node))
        else:
            cfg.http_directives.append(node)
    return cfg


def _find_http(parsed: list[dict]):
    for node in parsed:
        if node["directive"] == "http":
            return node.get("block", [])
    return None


def _build_server(node: dict, cfg: Config) -> Server:
    srv = Server(line=node.get("line", 0))
    for child in node.get("block", []):
        d = child["directive"]
        if d == "listen":
            srv.listens.append(_parse_listen(child.get("args", [])))
        elif d == "server_name":
            srv.server_names.extend(child.get("args", []))
        elif d == "location":
            srv.locations.append(_build_location(child, cfg))
        else:
            srv.directives.append(child)
    if not srv.listens:
        # nginx default: listen *:80 (or *:8000 for unprivileged) -- we use 80.
        srv.listens.append(Listen())
    return srv


def _parse_listen(args: list[str]) -> Listen:
    listen = Listen(raw=" ".join(args))
    if not args:
        return listen
    spec = args[0]
    listen.address, listen.port = _split_addr_port(spec)
    for flag in args[1:]:
        if flag == "default_server":
            listen.default_server = True
        elif flag == "ssl":
            listen.ssl = True
        elif flag == "http2":
            listen.http2 = True
    return listen


def _split_addr_port(spec: str) -> tuple[str, int]:
    # IPv6 like [::]:80 or [::1]:8080
    m = re.match(r"^\[(?P<addr>[^\]]+)\](?::(?P<port>\d+))?$", spec)
    if m:
        return m.group("addr"), int(m.group("port") or 80)
    if spec.startswith("unix:"):
        return spec, 0
    if ":" in spec:
        addr, _, port = spec.rpartition(":")
        if port.isdigit():
            return (addr or "0.0.0.0"), int(port)
    if spec.isdigit():
        return "0.0.0.0", int(spec)
    # Bare address (e.g. `listen localhost;` or `listen 127.0.0.1;`) -> port 80.
    return spec, 80


def _build_location(node: dict, cfg: Config) -> Location:
    args = node.get("args", [])
    if args and args[0] in _MODIFIERS:
        kind = LocationKind(args[0])
        pattern = args[1] if len(args) > 1 else ""
    elif args and str(args[0]).startswith("@"):
        kind = LocationKind.NAMED
        pattern = args[0]
    else:
        kind = LocationKind.PREFIX
        pattern = args[0] if args else ""

    directives: list[dict] = []
    children: list[Location] = []
    for child in node.get("block", []):
        if child["directive"] == "location":
            children.append(_build_location(child, cfg))
        else:
            directives.append(child)

    try:
        loc = Location(
            kind=kind,
            pattern=pattern,
            directives=directives,
            children=children,
            line=node.get("line", 0),
        )
    except PcreError as exc:
        if isinstance(exc, PcreSyntaxError):
            cfg.refusals.append(Refusal(
                "regex", node.get("line", 0),
                f"regex {pattern!r} does not compile (pcre2_compile failed: {exc})"))
        else:
            # nginx accepts some PCRE that Python's re cannot express; keep the
            # location as a non-matching regex so the rest still simulates.
            cfg.warnings.append(
                f"line {node.get('line')}: unsupported regex {pattern!r}: {exc}"
            )
        loc = Location(
            kind=LocationKind.PREFIX,
            pattern="\x00__unmatchable__",
            directives=directives,
            children=children,
            line=node.get("line", 0),
        )
    return loc


def _build_upstream(node: dict) -> Upstream:
    name = node.get("args", ["?"])[0]
    up = Upstream(name=name)
    for child in node.get("block", []):
        d = child["directive"]
        if d == "server":
            up.servers.append(_parse_upstream_server(child.get("args", [])))
        elif d in ("ip_hash", "least_conn", "random", "hash"):
            up.method = d
    return up


def _parse_upstream_server(args: list[str]) -> UpstreamServer:
    us = UpstreamServer(address=args[0] if args else "", raw=" ".join(args))
    for token in args[1:]:
        if token.startswith("weight="):
            us.weight = int(token.split("=", 1)[1])
        elif token == "down":
            us.down = True
        elif token == "backup":
            us.backup = True
    return us


def _build_map(node: dict) -> MapBlock:
    args = node.get("args", ["", ""])
    source = args[0] if len(args) > 0 else ""
    variable = args[1] if len(args) > 1 else ""
    mp = MapBlock(source=source, variable=variable)
    for child in node.get("block", []):
        key = child["directive"]
        vals = child.get("args", [])
        value = vals[0] if vals else ""
        if key == "default":
            mp.default = value
        elif key == "hostnames":
            mp.hostnames = True
        elif key in ("volatile", "include"):
            continue
        else:
            mp.entries.append(MapEntry(pattern=key, value=value))
    return mp
