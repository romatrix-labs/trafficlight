# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Render a Comparison for a terminal, and for a machine.

Named `output` rather than `report` because `routesim.report` is a proprietary
package: a relative `from .report import ...` inside an Apache-2.0 module is
indistinguishable, to a reader and to the export checker, from an import across
the licence boundary. The name that cannot be misread is the right one.

Two rules govern the wording, and both exist because this output is meant to be
attached to a change record:

1. **Never say "no divergences."** Say "no divergences across N requests
   covering M% of match edges." The corpus is the qualifier, and dropping it
   turns a measurement into a claim.
2. **Show the unverified regions as prominently as the findings.** A clean
   report over a config with three unsimulable locations is a partial result,
   and a reader who cannot see that has been misled by omission.
"""

from __future__ import annotations

import json
import sys
from collections import Counter

from ..config.fragment import SYNTHETIC
from .classify import CRITICAL, HIGH, LOW, MEDIUM

_MARK = {CRITICAL: "✗", HIGH: "✗", MEDIUM: "!", LOW: "·"}


def _supports_colour(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty()


class _Paint:
    def __init__(self, on: bool):
        self.on = on

    def __call__(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text

    def bold(self, t): return self("1", t)
    def dim(self, t): return self("2", t)
    def red(self, t): return self("31", t)
    def green(self, t): return self("32", t)
    def yellow(self, t): return self("33", t)
    def cyan(self, t): return self("36", t)

    def severity(self, sev: str, text: str) -> str:
        return {CRITICAL: self.red, HIGH: self.red, MEDIUM: self.yellow,
                LOW: self.dim}[sev](text)


def render_text(cmp, before_name: str, after_name: str, *, gate: str = "high",
                strict: bool = False, verbose: bool = False, stream=None) -> str:
    """The human report. Returns the text; also writes it if `stream` is given."""
    p = _Paint(_supports_colour(stream) if stream is not None else False)
    out: list = []
    w = out.append

    w("")
    w(f"  {p.bold('trafficlight diff')}  {before_name} {p.dim('->')} {after_name}")
    w("")
    for side in ("before", "after"):     # not sorted(): "after" would print first
        context = cmp.synthesised.get(side)
        if not context:
            continue
        name = before_name if side == "before" else after_name
        w("  " + p.yellow(f"! {name} is a fragment; this run synthesised "
                          f"{SYNTHETIC.get(context, context)}"))
    if cmp.synthesised:
        w("  " + p.dim("    the verdict describes the wrapped configuration, "
                       "not the file as deployed"))
        w("")

    if cmp.missing_includes:
        _missing_includes(cmp, before_name, after_name, w, p)

    cov = cmp.coverage
    if cov is not None and cov.measured:
        w(f"  Analyzed {p.bold(f'{cmp.total:,}')} requests · "
          f"{p.bold(f'{cov.percent}%')} match-edge coverage "
          f"{p.dim(f'({cov.hit}/{cov.total} match edges)')}")
    else:
        # Neither config declares a routable location. There is no surface to
        # compare, and "100% coverage" would be the most reassuring possible
        # way to report that nothing was checked.
        w(f"  Analyzed {p.bold(f'{cmp.total:,}')} requests · "
          + p.yellow("no routing surface to cover"))
    if cmp.truncated:
        w(p.yellow("  ! corpus truncated at the request limit; coverage is a floor"))
    w("")

    if not cmp.findings:
        if cov is not None and cov.measured:
            claim = (f"no divergences across {cmp.total:,} requests "
                     f"covering {cov.percent}% of match edges")
            if cmp.unsimulable:
                # A green tick above a list of unverified regions reads as a
                # pass to anyone who stops at the first line.
                n = len(cmp.unsimulable)
                w("  " + p.yellow(f"? {claim}, but {n} region{'s' if n != 1 else ''} "
                                  "could not be verified (listed below)"))
            else:
                w("  " + p.green(f"✓ {claim}"))
        else:
            w("  " + p.yellow("? nothing to compare: neither configuration "
                              "declares a location"))
    for finding in cmp.findings:
        mark = p.severity(finding.severity, _MARK[finding.severity])
        cls = p.severity(finding.severity, finding.cls.ljust(3))
        w(f"  {mark} {cls}  {p.cyan(finding.scope)}")
        w(f"        {p.dim(finding.name.lower())}  {finding.before} "
          f"{p.dim('->')} {finding.after}")
        detail = f"{finding.count:,} request{'s' if finding.count != 1 else ''} affected"
        if finding.variants > 1:
            detail += f", {finding.variants} distinct shapes"
        w(f"        {p.dim(detail)}")
        shown = finding.witnesses if verbose else finding.witnesses[:1]
        for witness in shown:
            w(f"        {p.dim('witness:')} {witness.method} {witness.path} "
              f"{p.dim('Host:')} {witness.host}")
        w("")

    if cmp.findings:
        w("  " + p.green(f"✓ {cmp.identical:,} requests behaviourally identical"))
        w("")

    if cmp.unsimulable:
        w("  " + p.yellow(p.bold("Not verified")) + p.dim(
            "  — these regions were not evaluated, in either direction"))
        for region in cmp.unsimulable:
            where = region.label or "(server root)"
            w(f"    {p.yellow('?')} {where} {p.dim(f'in {region.edge[0]} [{region.side}]')}")
            for reason in region.reasons:
                w(f"        {p.dim(reason)}")
        w("")

    if cov and cov.unreached:
        w("  " + p.dim(f"{len(cov.unreached)} match edge(s) no request reached "
                       "— not evidence of equivalence:"))
        for edge in cov.unreached[:8 if not verbose else len(cov.unreached)]:
            w("    " + p.dim(f"{cov.label(edge)} in {edge[0]}"))
        if not verbose and len(cov.unreached) > 8:
            w("    " + p.dim(f"... and {len(cov.unreached) - 8} more (--verbose)"))
        w("")

    counts = cmp.counts
    if cmp.findings:
        parts = [f"{n} {sev.lower()}" for sev, n in
                 sorted(counts.items(), key=lambda kv: ["Critical", "High", "Medium",
                                                        "Low"].index(kv[0]))]
        blocking = cmp.blocking(gate)
        code = cmp.exit_code(gate, strict)
        summary = (f"  {len(cmp.findings)} divergence"
                   f"{'s' if len(cmp.findings) != 1 else ''} · "
                   f"{' · '.join(parts)} · exit {code}")
        w(p.red(summary) if code else p.yellow(summary))
        if not blocking:
            w(p.dim(f"  (gate '{gate}' does not block on these classes)"))
    else:
        code = cmp.exit_code(gate, strict)
        w((p.red if code else p.green)(f"  0 divergences · exit {code}"))
    edits = cmp.unverified_edits
    if edits:
        what = f"  {edits} edit{'s' if edits != 1 else ''} not verified"
        w(p.red(what + " (--strict)") if strict
          else p.yellow(what + "; --strict makes this fail"))
    w("")

    text = "\n".join(out)
    if stream is not None:
        stream.write(text + "\n")
    return text


def _missing_includes(cmp, before_name: str, after_name: str, w, p) -> None:
    """Name every include that was skipped, and any that only one side has."""
    counts = {side: Counter(cmp.missing_includes.get(side, []))
              for side in ("before", "after")}
    for name in sorted(set(counts["before"]) | set(counts["after"])):
        was, now = counts["before"][name], counts["after"][name]
        note = "not found, so its directives were not evaluated"
        if was != now:
            note += f"; included {was}x before and {now}x after"
        w("  " + p.yellow(f"! include {name}: {note}"))
    w("")


def render_json(cmp, before_name: str, after_name: str, *, gate: str = "high",
                strict: bool = False, stream=None) -> str:
    payload = cmp.as_dict(gate=gate, strict=strict)
    payload["before"] = before_name
    payload["after"] = after_name
    text = json.dumps(payload, indent=2, sort_keys=False)
    if stream is not None:
        stream.write(text + "\n")
    return text
