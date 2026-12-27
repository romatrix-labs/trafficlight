# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""`routesim` — the open command line.

    routesim explain -c nginx.conf -r "GET /api/v2/users -H Host:api.example.com"
    routesim audit   -c nginx.conf
    routesim equiv   old.conf new.conf  # behavioural diff, D1-D12 classified
    routesim parse   -c nginx.conf      # dump the normalized model as JSON

This module is the whole CLI of the published Apache-2.0 package, and it is
also imported by the private superset's CLI — one implementation, so the two
cannot drift. `register()` and `dispatch()` are the seam: the private CLI adds
its own subparsers alongside these and falls through to `dispatch()` for
anything it does not handle itself.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .audit import audit_config
from .config import ConfigError, MissingIncludeError, load_file, load_possible_fragment
from .engine import evaluate, parse_request
from .engine.request import RequestSpecError
from .equiv import GATE_LEVELS, compare_configs, render_json, render_text

# ---- ANSI helpers (auto-disabled when not a TTY) ---------------------------

_COLOR = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def _bold(t): return _c("1", t)
def _dim(t): return _c("2", t)
def _green(t): return _c("32", t)
def _yellow(t): return _c("33", t)
def _red(t): return _c("31", t)
def _cyan(t): return _c("36", t)


# ---- the seam --------------------------------------------------------------

#: Commands defined here. The private CLI uses this to decide what to delegate.
COMMANDS = ("explain", "audit", "equiv", "parse")


def register(sub) -> None:
    """Add the open subcommands to an existing subparsers object."""
    p_explain = sub.add_parser("explain", help="trace one request through the config")
    p_explain.add_argument("-c", "--config", required=True)
    p_explain.add_argument("-r", "--request", required=True,
                           help='e.g. "GET /api/users -H Host:api.example.com"')
    p_explain.add_argument("--json", action="store_true")

    p_audit = sub.add_parser("audit", help="find shadowed / unreachable routes")
    p_audit.add_argument("-c", "--config", required=True)
    p_audit.add_argument("--json", action="store_true")

    p_equiv = sub.add_parser(
        "equiv", help="behavioural diff of two configs (D1-D12 classified)",
        description="Prove that two configs route every request in a generated "
                    "corpus identically -- or produce the requests where they "
                    "do not.")
    p_equiv.add_argument("before", help="the configuration in production today")
    p_equiv.add_argument("after", help="the proposed configuration")
    p_equiv.add_argument("--json", action="store_true",
                         help="machine-readable report, for a CI gate")
    p_equiv.add_argument("--gate", choices=GATE_LEVELS, default="high",
                         help="exit 1 when a finding is this severe or worse "
                              "(default: high)")
    p_equiv.add_argument("--limit", type=positive_int, default=4000, metavar="N",
                         help="cap the generated corpus at N requests "
                              "(default: 4000)")
    p_equiv.add_argument("--verbose", action="store_true",
                         help="every witness and every uncovered edge")
    p_equiv.add_argument("--strict", action="store_true",
                         help="also exit 1 when an edit could not be verified")
    p_equiv.add_argument("--allow-missing-includes", action="store_true",
                         help="compare even when an included file is not here; "
                              "each one is named in the report")

    p_parse = sub.add_parser("parse", help="dump the normalized config model")
    p_parse.add_argument("-c", "--config", required=True)


def load_config_or_exit(path: str):
    """Load a config, or print the error and return None.

    The existence check is up front on purpose: the loader wraps a missing file
    in a ConfigError, so catching FileNotFoundError below never fires and the
    user gets a parser-shaped message with a stray line number for a file that
    was never opened.
    """
    if not os.path.exists(path):
        print(_red(f"no such file: {path}"), file=sys.stderr)
        return None
    if os.path.isdir(path):
        print(_red(f"{path} is a directory; pass the nginx.conf inside it"), file=sys.stderr)
        return None
    try:
        config = load_file(path)
        for name in dict.fromkeys(config.missing_includes):
            print(_yellow(f"note: include {name} not found; continuing without it"),
                  file=sys.stderr)
        return config
    except ConfigError as exc:
        print(_red(f"config error: {exc}"), file=sys.stderr)
        return None
    except FileNotFoundError:                      # raced away between the two
        print(_red(f"no such file: {path}"), file=sys.stderr)
        return None


def refused(config, path: str) -> bool:
    """Print why nginx would refuse ``config`` and return True, if it would.

    A simulation of a config nginx will not start with describes traffic
    that can never flow, so explain, parse and equiv stop here.
    """
    if not getattr(config, "refusals", None):
        return False
    print(_red(f"config error: nginx would refuse to load {path}:"), file=sys.stderr)
    for r in config.refusals:
        print(_red(f"  {r}"), file=sys.stderr)
    return True


def _load_fragment_or_exit(path: str, allow_missing_includes: bool = False):
    """Load a config or a fragment. Returns (config, context); (None, None) on
    failure, after printing the error."""
    if not os.path.exists(path):
        print(_red(f"no such file: {path}"), file=sys.stderr)
        return None, None
    try:
        return load_possible_fragment(path, allow_missing_includes)
    except MissingIncludeError as exc:
        print(_red(f"config error: {path}: {exc}"), file=sys.stderr)
        print("  Put the file next to the config, or pass --allow-missing-includes "
              "to compare without it.", file=sys.stderr)
        return None, None
    except ConfigError as exc:
        print(_red(f"config error: {exc}"), file=sys.stderr)
        return None, None
    except OSError as exc:
        print(_red(f"cannot read {path}: {exc}"), file=sys.stderr)
        return None, None


def dispatch(args) -> int:
    """Run one of COMMANDS. Returns 1 for an unrecognised command."""
    if args.command not in COMMANDS:
        return 1
    if args.command == "equiv":
        return _cmd_equiv(args)     # takes two configs, not -c
    config = load_config_or_exit(args.config)
    if config is None:
        return 2
    if args.command == "audit":
        return _cmd_audit(config, args)   # reports refusals as findings
    if refused(config, args.config):
        return 2
    if args.command == "explain":
        return _cmd_explain(config, args)
    if args.command == "audit":
        return _cmd_audit(config, args)
    return _cmd_parse(config)


#: `--help` is the first thing a user of the published package sees, so it gets
#: written text rather than the module docstring -- which is aimed at
#: maintainers and mentions internals that have no business in public output.
_HELP = """\
Predict how a request flows through an nginx config -- which server block,
which location, the full rewrite/return chain, and the final upstream and URI
-- without deploying anything.

  routesim explain -c nginx.conf -r "GET /api/users -H Host:example.com"
  routesim audit   -c nginx.conf          # shadowed / unreachable routes
  routesim equiv   old.conf new.conf      # what changes about how traffic routes
  routesim parse   -c nginx.conf          # the normalized model, as JSON

`audit` and `equiv` exit non-zero when they find something, so both drop into
CI as-is. `equiv` reports coverage alongside its verdict: it never claims "no
divergences", only "no divergences across N requests covering M% of the
routing surface".
"""


def positive_int(text: str) -> int:
    """argparse type for a request limit. ``--limit 0`` used to run zero
    requests and print "0 divergences · exit 0" -- a passing gate that had
    checked nothing."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def guarded(fn):
    """Exit the way command-line tools do when the reader goes away.

    ``routesim parse ... | head`` closed the pipe under us and printed a
    BrokenPipeError traceback; Ctrl-C printed a KeyboardInterrupt one.
    """
    import functools

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except BrokenPipeError:
            # Python flushes stdout again at exit; point it somewhere harmless.
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            return 141
        except KeyboardInterrupt:
            print("", file=sys.stderr)
            return 130
    return wrapper


@guarded
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="routesim", description=_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    register(sub)
    return dispatch(parser.parse_args(argv))


# ---- commands --------------------------------------------------------------

def _cmd_explain(config, args) -> int:
    try:
        request = parse_request(args.request)
    except RequestSpecError as exc:
        print(_red(f"request error: {exc}"), file=sys.stderr)
        return 2
    trace = evaluate(config, request)
    if args.json:
        print(json.dumps(trace.as_dict(), indent=2))
        return 0
    _render_trace(trace)
    return 0


def _cmd_audit(config, args) -> int:
    findings = audit_config(config)
    if args.json:
        print(json.dumps([f.as_dict() for f in findings], indent=2))
        return 0 if not findings else 1
    if not findings:
        print(_green("✓ no shadowed or unreachable routes found"))
        return 0
    sev_color = {"error": _red, "warning": _yellow, "info": _cyan}
    for f in findings:
        tag = sev_color.get(f.severity, _dim)(f"[{f.severity}] {f.kind}")
        print(f"{tag}  {_bold(f.location)}  {_dim('(server line ' + str(f.server_line) + ')')}")
        print(f"    {f.message}")
        if f.example_path:
            print(f"    {_dim('example:')} {f.example_path}"
                  + (f"  {_dim('->')} {f.shadowed_by}" if f.shadowed_by else ""))
        print()
    print(_dim(f"{len(findings)} finding(s)"))
    return 1


def _cmd_equiv(args) -> int:
    # Most nginx configuration people have is an `include` fragment rather than
    # a standalone file. Refusing those would reject the majority of real input
    # on the first try; wrapping them is disclosed in the report instead.
    allow = getattr(args, "allow_missing_includes", False)
    loaded = [_load_fragment_or_exit(path, allow) for path in (args.before, args.after)]
    if any(config is None for config, _ in loaded):
        return 2
    if any([refused(c, p) for (c, _), p in zip(loaded, (args.before, args.after))]):
        return 2
    (before, ctx_before), (after, ctx_after) = loaded

    comparison = compare_configs(before, after, limit=args.limit)
    comparison.synthesised = {side: ctx for side, ctx in
                              (("before", ctx_before), ("after", ctx_after))
                              if ctx and ctx != "none"}
    render = render_json if args.json else render_text
    kwargs = {} if args.json else {"verbose": args.verbose}
    strict = getattr(args, "strict", False)
    render(comparison, args.before, args.after, gate=args.gate, strict=strict,
           stream=sys.stdout, **kwargs)
    return comparison.exit_code(args.gate, strict)


def _cmd_parse(config) -> int:
    out = {
        "servers": [
            {
                "line": s.line,
                "listens": [{"address": l.address, "port": l.port,
                             "default_server": l.default_server, "ssl": l.ssl}
                            for l in s.listens],
                "server_name": s.server_names,
                "locations": [_loc_dict(l) for l in s.locations],
            }
            for s in config.servers
        ],
        "upstreams": {
            name: [srv.raw for srv in up.servers] for name, up in config.upstreams.items()
        },
        "maps": [{"source": m.source, "variable": m.variable, "entries": len(m.entries)}
                 for m in config.maps],
        "warnings": config.warnings,
    }
    print(json.dumps(out, indent=2))
    return 0


def _loc_dict(loc) -> dict:
    return {
        "modifier": loc.kind.value or "(prefix)",
        "pattern": loc.pattern,
        "line": loc.line,
        "children": [_loc_dict(c) for c in loc.children],
    }


def _render_trace(trace) -> None:
    r = trace
    print(_bold("REQUEST"))
    print(f"  {_cyan(r.request_method)} {r.request_uri}"
          f"   {_dim('Host:')} {r.request_host or '(none)'}")
    print()

    print(_bold("SERVER"))
    if r.server_block is not None:
        names = " ".join(r.server_block.server_names) or "(no server_name)"
        print(f"  {_green('→')} line {r.server_block.line}   {_dim('server_name')} {names}")
    print(f"  {_dim(r.server.reason if r.server else '')}")
    print()

    print(_bold("LOCATION"))
    if r.location and r.location.location:
        loc = r.location.location
        print(f"  {_green('→')} {_bold(loc.label)}   {_dim('(line ' + str(loc.line) + ')')}")
        print(f"  {_dim('rule:')} {r.location.rule}")
        if r.location.also_matched:
            others = ", ".join(l.label for l in r.location.also_matched if l)
            if others:
                print(f"  {_dim('also matched (lost on precedence):')} {others}")
    else:
        print(f"  {_yellow('no location matched')}")
    print()

    if r.steps:
        print(_bold("TRANSFORMATION CHAIN"))
        for s in r.steps:
            line = f"  {_dim(s.phase + ':')} {s.detail}"
            print(line)
            if s.uri_before is not None and s.uri_before != s.uri_after:
                print(f"      {_red(s.uri_before)} {_dim('→')} {_green(s.uri_after)}")
        print()

    if r.headers_added:
        print(_bold("RESPONSE HEADERS ADDED"))
        for k, v in r.headers_added.items():
            print(f"  {k}: {v}")
        print()

    print(_bold("OUTCOME"))
    _render_outcome(r.outcome)
    if r.warnings or r.unresolved:
        print()
        print(_bold("WARNINGS"))
        for name, why in sorted(r.unresolved.items()):
            print(f"  {_yellow('!')} {name}: {why}")
        for w in r.warnings:
            print(f"  {_yellow('!')} {w}")


def _render_outcome(outcome) -> None:
    if outcome is None:
        print(f"  {_yellow('no outcome (request would fall through)')}")
        return
    kind = outcome.kind
    if kind == "proxy":
        print(f"  {_green('PROXY')} → {_bold(outcome.target_url)}")
        print(f"  {_dim('upstream:')} {outcome.upstream}")
        if outcome.resolved_servers:
            print(f"  {_dim('servers:')} {', '.join(outcome.resolved_servers)}")
        print(f"  {_dim('URI to backend:')} {outcome.target_uri}")
    elif kind == "redirect":
        print(f"  {_cyan(str(outcome.status) + ' REDIRECT')} → {_bold(outcome.location_header or '')}")
    elif kind == "return":
        print(f"  {_cyan('HTTP ' + str(outcome.status))}"
              + (f"   body={outcome.body!r}" if outcome.body else ""))
    elif kind == "try_files":
        print(f"  {_cyan('TRY_FILES')}  {outcome.summary}")
    elif kind == "static":
        print(f"  {_cyan('STATIC')}  {outcome.resolved_path}  {_dim('(filesystem not simulated)')}")
    elif kind == "error":
        print(f"  {_red('ERROR')}  {outcome.summary}")
    else:
        print(f"  {outcome.summary}")


if __name__ == "__main__":
    raise SystemExit(main())
