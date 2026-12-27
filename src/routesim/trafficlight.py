# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""`trafficlight` — the product front door.

One engine, two names. `trafficlight` is the command a platform engineer runs;
`routesim` is the same code under the name the repository has always used, and
both dispatch into :mod:`routesim.cli_core`. That is deliberate: the August
decision to retire the Trafficlight name was made because a *second
implementation* of nginx location precedence would drift from the first, and a
publicly wrong tool destroys the fidelity claim the product sells. A second
front door onto one engine carries none of that risk, and the verb the user
wants is `diff`, not `equiv`.

    trafficlight diff old.conf new.conf      # what changes about routing
    trafficlight audit nginx.conf            # shadowed / unreachable routes
    trafficlight explain nginx.conf "GET /api/users -H Host:example.com"

`diff` is `routesim equiv` with positional arguments; `audit` and `explain`
take their config positionally too, because a product CLI should not make a
user type `-c`.
"""

from __future__ import annotations

import argparse
import sys

from . import cli_core
from .equiv import GATE_LEVELS

_HELP = """\
Prove that a proposed nginx configuration routes every request the same way the
one it replaces does -- or get the exact requests where it does not.

  trafficlight diff old.conf new.conf       classified behavioural diff
  trafficlight diff old.conf new.conf --json    machine-readable, for a CI gate
  trafficlight audit nginx.conf             shadowed / unreachable routes
  trafficlight audit --ingress k8s/         ingress-nginx annotations with no
                                            Gateway API equivalent
  kubectl get ingress -A -o yaml | trafficlight audit --ingress -
                                            the same, for a live cluster
  trafficlight explain nginx.conf "GET /api/users -H Host:example.com"

`diff` classifies every difference D1-D12 by severity and exits 1 when one is
at or above the gate level (default: high), so it drops into CI unchanged. It
reports coverage next to the verdict and never claims "no divergences" -- only
"no divergences across N requests covering M% of the routing surface".
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trafficlight", description=_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p_diff = sub.add_parser(
        "diff", help="behavioural diff of two configs (D1-D12 classified)",
        description="Simulate a request corpus against both configurations and "
                    "classify every difference in how they route it.")
    p_diff.add_argument("before", help="the configuration in production today")
    p_diff.add_argument("after", help="the proposed configuration")
    p_diff.add_argument("--json", action="store_true",
                        help="machine-readable report, for a CI gate")
    p_diff.add_argument("--gate", choices=GATE_LEVELS, default="high",
                        help="exit 1 when a finding is this severe or worse "
                             "(default: high)")
    p_diff.add_argument("--limit", type=int, default=4000, metavar="N",
                        help="cap the generated corpus at N requests (default: 4000)")
    p_diff.add_argument("--verbose", action="store_true",
                        help="every witness and every uncovered edge")

    p_diff.add_argument("--strict", action="store_true",
                        help="also exit 1 when an edit could not be verified")
    p_diff.add_argument("--allow-missing-includes", action="store_true",
                        help="compare even when an included file is not here; "
                             "each one is named in the report")

    p_audit = sub.add_parser(
        "audit", help="find shadowed / unreachable routes, or (--ingress) "
                      "ingress-nginx annotations with no Gateway API equivalent")
    p_audit.add_argument("config", nargs="?",
                         help="nginx.conf to audit (omit when using --ingress)")
    p_audit.add_argument("--ingress", nargs="+", metavar="PATH",
                         help="audit Kubernetes Ingress manifests for migration risk: "
                              "files, folders (searched for *.yaml / *.yml), glob "
                              "patterns, or - to read standard input")
    p_audit.add_argument("--gate", choices=["none", "critical", "high", "medium", "low"],
                         default="high",
                         help="with --ingress: exit 1 at this severity or worse (default: high)")
    p_audit.add_argument("--json", action="store_true")

    p_explain = sub.add_parser("explain", help="trace one request through the config")
    p_explain.add_argument("config")
    p_explain.add_argument("request",
                           help='e.g. "GET /api/users -H Host:api.example.com"')
    p_explain.add_argument("--json", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "diff":
        # `diff` here is `equiv` there. Renaming the attribute rather than
        # duplicating the implementation is what keeps the two front doors from
        # becoming two behaviours.
        args.command = "equiv"
        return cli_core.dispatch(args)

    if args.command == "audit" and args.ingress:
        from .ingress_audit import run
        return run(args.ingress, args.json, args.gate)
    if args.command == "audit" and not args.config:
        build_parser().error("audit needs an nginx config or --ingress FILE...")

    return cli_core.dispatch(args)


if __name__ == "__main__":
    raise SystemExit(main())
