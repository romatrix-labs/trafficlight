# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Run a two-config behavioural comparison and produce a Comparison.

    A, B are behaviourally equivalent over corpus C
      iff  behaviour(A, r) == behaviour(B, r)  for every r in C

The verdict is always qualified by the corpus. This module never emits "no
divergences"; it emits "no divergences across N requests covering M% of match
edges", because the first is a claim the evidence cannot support and the second
is exactly what was measured. Coverage is a proxy for adequacy, not a proof of
it, and the report says that too.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace

from ..config.model import Config
from ..engine import Request, evaluate, evaluate_fallback
from . import classify
from .behaviour import Behaviour, from_trace, location_id
from .rules import changed_locations, changed_rules
from .corpus import Coverage, Probe, build_corpus, edge_labels, match_edges

#: Blocking policy for the CI gate, weakest to strongest.
GATE_LEVELS = ("none", "critical", "high", "medium", "low")


@dataclass
class Unsimulable:
    """A region the engine declined to evaluate, and why.

    Declared rather than guessed. A location holding a Lua block is not
    evidence of equivalence in either direction, and a report that silently
    counted it as agreement would be wrong in the one way that matters.
    """

    edge: tuple                      # (server, location_id)
    reasons: tuple
    side: str                        # "before" | "after" | "both"
    label: str = ""                  # the location as a human wrote it

    def as_dict(self) -> dict:
        return {"server": self.edge[0], "location": self.label or "(server root)",
                "reasons": list(self.reasons), "side": self.side}


@dataclass
class Comparison:
    probes: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    identical: int = 0
    coverage: Coverage = None
    unsimulable: list = field(default_factory=list)
    truncated: bool = False
    #: side -> the context invented to make a fragment parse ("server", ...).
    #: Anything derived from a wrapped fragment is behaviour attributed to a
    #: configuration that does not exist as written, and every surface that
    #: prints a verdict has to disclose it.
    synthesised: dict = field(default_factory=dict)
    #: side -> `include` targets that were not found, one entry per occurrence.
    missing_includes: dict = field(default_factory=dict)

    @property
    def total(self) -> int:
        return len(self.probes)

    @property
    def diverging(self) -> int:
        return self.total - self.identical

    def by_severity(self, severity: str) -> list:
        return [f for f in self.findings if f.severity == severity]

    @property
    def counts(self) -> dict:
        out = {}
        for finding in self.findings:
            out[finding.severity] = out.get(finding.severity, 0) + 1
        return out

    def blocking(self, gate: str = "high") -> list:
        """Findings at or above the gate level."""
        if gate == "none":
            return []
        ceiling = {"critical": 0, "high": 1, "medium": 2, "low": 3}[gate]
        return [f for f in self.findings
                if classify.SEVERITY_ORDER[f.severity] <= ceiling]

    @property
    def unverified_edits(self) -> int:
        """Edits whose effect this comparison could not determine.

        A region that is not evaluated on either side but was not touched does
        not count: a config with one `deny` line would otherwise never pass
        `--strict`. An include missing from both sides is the same case.
        """
        missing = {side: Counter(self.missing_includes.get(side, []))
                   for side in ("before", "after")}
        names = set(missing["before"]) | set(missing["after"])
        return (sum(1 for u in self.unsimulable if u.side != "both")
                + sum(1 for n in names if missing["before"][n] != missing["after"][n]))

    def exit_code(self, gate: str = "high", strict: bool = False) -> int:
        if self.blocking(gate):
            return 1
        return 1 if strict and self.unverified_edits else 0

    def as_dict(self, gate: str = "high", strict: bool = False) -> dict:
        return {
            "schema": "trafficlight.comparison/1",
            "requests": self.total,
            "identical": self.identical,
            "diverging": self.diverging,
            "truncated": self.truncated,
            "coverage": {
                "match_edges": self.coverage.total if self.coverage else 0,
                "reached": self.coverage.hit if self.coverage else 0,
                "percent": self.coverage.percent if self.coverage else 0.0,
                "unreached": [{"server": e[0], "location": self.coverage.label(e)}
                              for e in (self.coverage.unreached if self.coverage else [])],
            },
            "findings": [f.as_dict() for f in self.findings],
            "severity_counts": self.counts,
            "unsimulable": [u.as_dict() for u in self.unsimulable],
            "synthesised_context": self.synthesised,
            "missing_includes": self.missing_includes,
            "unverified_edits": self.unverified_edits,
            "gate": gate,
            "strict": strict,
            "verdict": "divergent" if self.findings else "equivalent-over-corpus",
            "exit_code": self.exit_code(gate, strict),
        }


def compare_configs(before: Config, after: Config, *, limit: int = 4000,
                    corpus: list = None) -> Comparison:
    """Compare two configs over a generated (or supplied) request corpus."""
    probes = corpus if corpus is not None else build_corpus([before, after], limit=limit)

    labels = {**edge_labels(after), **edge_labels(before)}
    edges_before, edges_after = match_edges(before), match_edges(after)
    all_edges = edges_before | edges_after
    ids_before = {e[1] for e in edges_before if e[1]}
    ids_after = {e[1] for e in edges_after if e[1]}

    # Edge -> how many probes selected it. The count is what makes a D7/D8
    # finding actionable ("47 requests used to land here") rather than a bare
    # assertion that something moved.
    reached_before: dict = {}
    reached_after: dict = {}
    unsimulable: dict = {}
    hits_before: set = set()
    hits_after: set = set()
    edits: dict = {}
    rows: list = []
    identical = 0

    for probe in probes:
        # A fresh Request per side. `evaluate` rebinds rather than mutates, so
        # sharing one would work today -- and the day it stops working, the
        # second side would silently be routed on a rewritten URI and every
        # comparison would become meaningless without failing. Not worth it.
        b_before = _behaviour(before, probe, hits_before)
        b_after = _behaviour(after, probe, hits_after)

        _record_reach(b_before, reached_before, edges_before)
        _record_reach(b_after, reached_after, edges_after)
        _record_unsimulable(b_before, "before", unsimulable)
        _record_unsimulable(b_after, "after", unsimulable)

        _record_edits(b_before, b_after, edits)

        divergences = classify.compare(
            b_before, b_after,
            locations_before=ids_before, locations_after=ids_after,
        )
        if divergences:
            rows.append((probe, divergences))
        else:
            identical += 1

    findings = classify.aggregate(rows)
    findings.extend(classify.corpus_level(
        reached_before, reached_after, ids_before, ids_after, labels))
    findings.sort(key=lambda f: f.sort_key)

    return Comparison(
        probes=list(probes),
        findings=findings,
        identical=identical,
        coverage=Coverage(edges=all_edges,
                          reached=set(reached_before) | set(reached_after),
                          labels=labels),
        unsimulable=[Unsimulable(edge, tuple(sorted(v["reasons"])), _side(v["sides"]),
                                 label=labels.get(edge, ""))
                     for edge, v in sorted(unsimulable.items())]
        + _edited(edits, labels)
        + _unexercised(before, after, hits_before, hits_after),
        truncated=corpus is None and len(probes) >= limit,
        missing_includes={side: list(config.missing_includes)
                          for side, config in (("before", before), ("after", after))
                          if config.missing_includes},
    )


def _behaviour(config: Config, probe: Probe, hits: set) -> Behaviour:
    request = Request(method=probe.method, uri=probe.path,
                      headers={"Host": probe.host}, scheme=probe.scheme,
                      port=probe.port)
    trace = evaluate(config, request)
    result = from_trace(trace, config)
    _record_hits(trace, result, hits)
    spare = evaluate_fallback(config, request, trace)
    if spare is not None:
        fallback = from_trace(spare, config)
        _record_hits(spare, fallback, hits)
        result = replace(result, fallback=fallback)
    return result


def _record_hits(trace, b: Behaviour, hits: set) -> None:
    hits |= trace.rules_hit
    if trace.locations_visited:
        last = trace.locations_visited[-1]
        for loc in last.chain or [last.location]:
            if loc is not None:
                hits.add(("answered", b.server, location_id(loc)))
    for match in trace.locations_visited:
        for loc in match.chain or [match.location]:
            if loc is not None:
                hits.add(("location", b.server, location_id(loc)))


def _record_edits(before: Behaviour, after: Behaviour, acc: dict) -> None:
    """Directives in force on one side only that no field of a Behaviour
    evaluates: a `proxy_cache`, a third-party module, an http-level setting."""
    if before.fallback is not None and after.fallback is not None:
        _record_edits(before.fallback, after.fallback, acc)
    if before.location_id != after.location_id:
        return          # another block answered; that is a finding already
    was, now = dict(before.residual), dict(after.residual)
    for name in was.keys() | now.keys():
        if was.get(name) == now.get(name):
            continue
        if (name in classify.FILE_DIRECTIVES
                and before.action in ("static", "try_files")):
            continue    # reported as D5
        for side, b, mine, other in (("before", before, was, now),
                                     ("after", after, now, was)):
            for node in mine.get(name, ()):
                if node not in other.get(name, ()):
                    acc.setdefault((side, node), set()).add((b.server, b.location_id))


def _edited(edits: dict, labels: dict) -> list:
    out: list = []
    for (side, node), edges in sorted(edits.items(), key=lambda kv: repr(kv[0])):
        text = " ".join([node[0], *node[1]])
        if node[2]:
            text += " { ... }"
        first = sorted(edges)[0]
        where = labels.get(first) or first[1] or "(server root)"
        if len(edges) > 1:
            where += f" and {len(edges) - 1} more"
        out.append(Unsimulable(
            first, (f"edited directive whose effect is not evaluated; applies to {where}",),
            side, label=text))
    return out


def _unexercised(before: Config, after: Config, hits_before: set,
                 hits_after: set) -> list:
    """Edited `if`, `rewrite` and `map` rules that no request satisfied.

    A condition on a header, a cookie or a method is the usual case: the corpus
    sends plain GETs, so agreement across it says nothing about that rule.
    """
    out: list = []
    for side, found, hits in zip(("before", "after"), changed_rules(before, after),
                                 (hits_before, hits_after)):
        groups: dict = {}
        for rule in found:
            if rule.hit in hits:
                continue
            if rule.group:
                groups.setdefault(rule.group, []).append(rule.label)
            else:
                out.append(Unsimulable(
                    rule.edge, ("edited rule that no generated request satisfied",),
                    side, label=rule.label))
        for name, entries in groups.items():
            shown = ", ".join(entries[:3])
            if len(entries) > 3:
                shown += f" and {len(entries) - 3} more"
            out.append(Unsimulable(
                ("http", ""), (f"edited entries that no generated request used: {shown}",),
                side, label=name))
    for side, found, hits in zip(("before", "after"), changed_locations(before, after),
                                 (hits_before, hits_after)):
        for edge, label, extra in found:
            if ("location", *edge) not in hits:
                out.append(Unsimulable(
                    edge, ("edited location that no generated request reached",),
                    side, label=label))
            elif extra and ("answered", *edge) not in hits:
                # Every request left it through a rewrite, so nothing compared
                # these. nginx still applies some, `limit_except` for one.
                out.append(Unsimulable(
                    edge, (f"edited {', '.join(extra)}, but every generated "
                           "request was rewritten on to another location",),
                    side, label=label))
    return out


def _record_reach(b: Behaviour, reached: dict, declared: set) -> None:
    # Every location the request passed through counts as exercised, including
    # ones it left via `rewrite ... last`. The terminal location alone would
    # understate coverage and produce a D7 for a block the corpus did reach.
    # (A `try_files` fallback is conditional and does not count as reached.)
    for loc in dict.fromkeys((b.location_id, *b.visited)):
        edge = (b.server, loc)
        if edge in declared:
            reached[edge] = reached.get(edge, 0) + 1


def _record_unsimulable(b: Behaviour, side: str, acc: dict) -> None:
    reasons = [desc for _, desc in b.unmodelled] + list(b.warnings)
    if not reasons:
        return
    entry = acc.setdefault((b.server, b.location_id), {"reasons": set(), "sides": set()})
    entry["reasons"].update(reasons)
    entry["sides"].add(side)


def _side(sides: set) -> str:
    return "both" if len(sides) > 1 else next(iter(sides))
