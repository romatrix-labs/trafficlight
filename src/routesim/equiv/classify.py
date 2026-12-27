# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""The D1-D12 divergence taxonomy.

An unclassified diff is noise, and noise kills CI gates -- a gate that fires on
everything gets disabled in a week. So every difference between two Behaviour
tuples is assigned a class and a severity, and the gate's policy is expressed in
those terms ("block on Critical") rather than on a raw count.

Two classes are decided at the corpus level rather than per request, because no
single request can see them: D7 (a location that used to win and now never does)
and D8 (its inverse) are statements about the whole probe set. They are computed
in :func:`corpus_level` after every probe has run.

D6 is the reason D1 is not simply "the location changed". If both configs
declare both locations and the winner swapped, nothing was added or removed --
the *precedence order* changed, which is a different bug with a different fix.
Reporting that as D1 would send the engineer looking for a location that is
right there.
"""

from __future__ import annotations

from dataclasses import dataclass, field

CRITICAL, HIGH, MEDIUM, LOW = "Critical", "High", "Medium", "Low"

#: class -> (name, severity). The single source of truth; the report, the JSON
#: schema and the CI policy all read severities from here.
TAXONOMY = {
    "D1":  ("Location match changed", CRITICAL),
    "D2":  ("Upstream target changed", CRITICAL),
    "D3":  ("Upstream URI path changed", CRITICAL),
    "D4":  ("Rewrite chain changed", HIGH),
    "D5":  ("Terminal action changed", CRITICAL),
    "D6":  ("Precedence reorder", HIGH),
    "D7":  ("Newly unreachable location", MEDIUM),
    "D8":  ("Newly reachable location", MEDIUM),
    "D9":  ("Header mutation changed", MEDIUM),
    "D10": ("Timeout / buffer / limit changed", LOW),
    "D11": ("TLS or SNI binding changed", HIGH),
    "D12": ("Behaviour-bearing directive dropped", CRITICAL),
}

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}

#: Classes whose findings are grouped by the *edit* rather than by the location.
#: A header, tuning or TLS directive is often written once and inherited by
#: every location under it; grouping those per location turns one edit into a
#: page of findings, and a gate that prints a page gets switched off.
_FACET_CLASSES = ("D9", "D10", "D11")


def _name(d) -> str:
    return TAXONOMY[d.cls][0] + (", same handling" if d.same_handling else "")


def _severity(d) -> str:
    """Low when only the matching block changed.

    Splitting one path out of `/api/` to raise its upload limit moves that path
    to a new location by design. Calling it Critical fails the gate for a
    request that reaches the same upstream with the same URI.
    """
    return LOW if d.same_handling else TAXONOMY[d.cls][1]


@dataclass(frozen=True)
class Divergence:
    """One class of difference, observed on one probe.

    `scope` is the routing element that caused it -- almost always the location
    that decided the request. It is what findings are grouped by, so that one
    edited location produces one finding however many requests flow through it.
    """

    cls: str
    before: str
    after: str
    scope: str = ""
    #: D1/D6 only: another block answered, and nothing else about the request
    #: changed that is not reported as a finding of its own.
    same_handling: bool = False

    @property
    def name(self) -> str:
        return _name(self)

    @property
    def severity(self) -> str:
        return _severity(self)


@dataclass
class Finding:
    """Divergences of the same class and shape, aggregated across the corpus.

    A prefix change that alters 400 requests is one finding with 400 requests
    behind it, not 400 findings. The witnesses are what make it actionable: an
    engineer reproduces the report by replaying one of them.
    """

    cls: str
    before: str                                     # a representative example
    after: str
    scope: str = ""                                 # the location responsible
    witnesses: list = field(default_factory=list)   # Probe objects
    count: int = 0
    variants: int = 1                               # distinct before->after shapes
    same_handling: bool = False                     # see Divergence

    @property
    def name(self) -> str:
        return _name(self)

    @property
    def severity(self) -> str:
        return _severity(self)

    @property
    def sort_key(self) -> tuple:
        return (SEVERITY_ORDER[self.severity], self.cls, -self.count, self.scope)

    def as_dict(self) -> dict:
        return {
            "class": self.cls,
            "name": self.name,
            "severity": self.severity,
            "scope": self.scope,
            "before": self.before,
            "after": self.after,
            "requests_affected": self.count,
            "distinct_shapes": self.variants,
            "witnesses": [w.as_dict() for w in self.witnesses],
        }


def compare(before, after, *, locations_before: set, locations_after: set) -> list:
    """Every way `before` and `after` differ, as classified Divergences.

    `locations_*` are the location ids each config declares (not the ones it
    selected), which is what separates D1 from D6.
    """
    out: list = []
    scope = before.location or after.location or before.server or "(server root)"

    def note(cls: str, was, now, where: str = None, same: bool = False) -> None:
        out.append(Divergence(cls, str(was), str(now), where or scope, same))

    if before.server != after.server:
        # A different server block answered: the name/port binding moved. That
        # is a TLS/SNI-class change even when both sides then proxy identically.
        note("D11", before.server or "(none)", after.server or "(none)",
             where="server selection")

    if before.location_id != after.location_id:
        both_declare = all(
            loc in locations_before and loc in locations_after
            for loc in (before.location_id, after.location_id)
        )
        # D6, not D1, when both configs declare both locations: nothing was
        # added or removed, the precedence order changed. Reporting that as a
        # missing location sends the engineer looking for one that is right
        # there.
        note("D6" if both_declare else "D1",
             before.location or "(server root)", after.location or "(server root)",
             where=before.location or after.location or "(server root)",
             same=_same_handling(before, after))

    if before.action != after.action or before.status != after.status \
            or before.body != after.body \
            or before.redirect_target != after.redirect_target:
        note("D5", before.summary(), after.summary())
    else:
        # Only meaningful when the terminal action is the same on both sides:
        # "the upstream changed" is not a useful thing to say about a request
        # that stopped being proxied at all -- D5 already said that.
        if before.action in ("static", "try_files") and (
                before.upstream_uri != after.upstream_uri
                or before.try_code != after.try_code
                or _files(before) != _files(after)):
            note("D5", _files_summary(before, after), _files_summary(after, before))
        if before.action == "proxy":
            if (before.upstream != after.upstream
                    or before.upstream_detail != after.upstream_detail):
                note("D2", *_upstreams(before, after))
            elif before.balancing != after.balancing:
                note("D10", *_facet_delta(before.balancing, after.balancing))
            if before.upstream_uri != after.upstream_uri:
                note("D3", before.upstream_uri or "(empty)",
                     after.upstream_uri or "(empty)")

    if before.rewrite_chain != after.rewrite_chain:
        note("D4", _chain(before.rewrite_chain), _chain(after.rewrite_chain))

    # The facet classes report only what *differs*. Printing the whole
    # inherited set instead would make one `client_max_body_size` edit at http
    # scope read as a different finding under every location that inherits it.
    for cls, was, now in (
        ("D9", *_facet_delta(before.headers_client, after.headers_client)),
        ("D9", *_facet_delta(before.headers_upstream, after.headers_upstream)),
        ("D10", *_facet_delta(before.tuning, after.tuning)),
        ("D11", *_facet_delta(before.tls, after.tls)),
    ):
        if was is not None:
            note(cls, was, now)

    dropped = set(before.unmodelled) - set(after.unmodelled)
    if before.fallback is not None and after.fallback is not None:
        # Same try_files, so what differs is what answers a missing file.
        seen = {(d.cls, d.before, d.after) for d in out}
        for d in compare(before.fallback, after.fallback,
                         locations_before=locations_before,
                         locations_after=locations_after):
            if (d.cls, d.before, d.after) not in seen:
                out.append(d)
    if dropped:
        # Critical on purpose. The engine cannot evaluate what these directives
        # did, so their removal is a behaviour change of *unknown size* -- the
        # one thing a verification tool must never quietly score as equivalent.
        note("D12", _pairs(tuple(sorted(dropped))), "(dropped)")

    return out


#: Directives that decide which file a static or try_files request gets.
FILE_DIRECTIVES = ("root", "alias", "index", "try_files", "autoindex")


def _files(b) -> tuple:
    return tuple(e for e in b.residual if e[0] in FILE_DIRECTIVES)


def _files_summary(b, other) -> str:
    """The terminal action, plus the file directives the other side lacks."""
    theirs = dict(_files(other))
    own = [f"{name} {' '.join(node[1])}" for name, nodes in _files(b)
           if theirs.get(name) != nodes for node in nodes]
    text = b.summary() + (f" ={b.try_code}" if b.try_code else "")
    return text + (f" [{'; '.join(own)}]" if own else "")


def _upstreams(before, after) -> tuple:
    def text(b) -> str:
        name = b.upstream or "(none)"
        if before.upstream != after.upstream or not b.upstream_detail:
            return name
        scheme, servers = b.upstream_detail
        return f"{scheme}://{name}" + (f" ({', '.join(servers)})" if servers else "")
    return text(before), text(after)


def _same_handling(before, after) -> bool:
    """True when a changed location changed nothing else that goes unreported.

    Deliberately strict: a gap on either side, or any directive this tool does
    not compare (`proxy_cache`, `internal`, a different `root`), keeps the full
    severity. Headers, limits and TLS may differ -- each is its own finding.
    """
    return (before.is_simulable and after.is_simulable
            and before.server == after.server
            and before.action == after.action
            and before.status == after.status
            and before.body == after.body
            and before.redirect_target == after.redirect_target
            and before.upstream == after.upstream
            and before.upstream_uri == after.upstream_uri
            and before.rewrite_chain == after.rewrite_chain
            and before.upstream_detail == after.upstream_detail
            and before.balancing == after.balancing
            and before.try_code == after.try_code
            and before.fallback == after.fallback
            and before.residual == after.residual)


def corpus_level(reach_before: dict, reach_after: dict,
                 locations_before: set, locations_after: set,
                 labels: dict) -> list:
    """D7 and D8: reachability changes only the whole corpus can show.

    `reach_*` map each (server, location) edge to the number of probes that
    selected it. A location no probe reached on either side is *not* reported:
    the corpus failed to cover it, which the coverage number already says, and
    calling it unreachable would be a claim the evidence does not support.

    The scope carries the server, because two servers routinely declare the
    same location and a finding that says only `location /` cannot be acted on.
    """
    findings: list = []

    for edge in sorted(set(reach_before) - set(reach_after)):
        if edge[1] and edge[1] not in locations_after:
            continue        # removed outright: that is D1, not a shadowing bug
        findings.append(Finding(
            "D7", f"selected by {reach_before[edge]} request(s)", "never selected",
            scope=_edge_scope(edge, labels), count=reach_before[edge]))

    for edge in sorted(set(reach_after) - set(reach_before)):
        if edge[1] and edge[1] not in locations_before:
            continue        # newly added location; D1 already reports the move
        findings.append(Finding(
            "D8", "never selected", f"selected by {reach_after[edge]} request(s)",
            scope=_edge_scope(edge, labels), count=reach_after[edge]))

    return findings


def _edge_scope(edge: tuple, labels: dict) -> str:
    return f"{labels.get(edge) or edge[1] or '(server root)'} in {edge[0]}"


def aggregate(rows: list) -> list:
    """Group per-probe Divergences into Findings.

    `rows` is [(probe, [Divergence, ...]), ...]. Grouping is by (class, scope)
    rather than by the literal before/after values, because those are per
    request: a single edited `proxy_pass` produces a different URI pair for
    every path that flows through it, and grouping on the pair would report one
    config change as forty findings. One edited location, one line, with the
    count carrying the blast radius and `variants` saying how many distinct
    shapes it took.
    """
    groups: dict = {}
    for probe, divergences in rows:
        for d in divergences:
            key = ((d.cls, d.before, d.after) if d.cls in _FACET_CLASSES
                   else (d.cls, d.scope, d.same_handling))
            finding = groups.get(key)
            if finding is None:
                # The first observation supplies the example shown in the
                # report; witnesses below make it reproducible.
                finding = groups[key] = Finding(d.cls, d.before, d.after, scope=d.scope,
                                                same_handling=d.same_handling)
                finding._shapes = set()
                finding._scopes = set()
            finding.count += 1
            finding._shapes.add((d.before, d.after))
            finding._scopes.add(d.scope)
            if len(finding.witnesses) < 3:
                finding.witnesses.append(probe)
    for finding in groups.values():
        finding.variants = len(finding._shapes)
        finding.scope = _scope_label(finding._scopes)
        del finding._shapes, finding._scopes
    return sorted(groups.values(), key=lambda f: f.sort_key)


def _scope_label(scopes: set) -> str:
    """Name the place a finding applies to, without printing a wall of them."""
    ordered = sorted(scopes)
    if len(ordered) <= 2:
        return ", ".join(ordered)
    return f"{ordered[0]}, {ordered[1]} and {len(ordered) - 2} more"


def _chain(chain: tuple) -> str:
    if not chain:
        return "(no rewrite)"
    return " -> ".join([chain[0][0]] + [step[1] for step in chain])


def _facet_delta(before: tuple, after: tuple):
    """The directives that changed between two facets, as (before, after).

    Returns (None, None) when the facets are identical. Entries are compared as
    sets of (directive, args), so a directive present on one side only appears
    on that side and nowhere else -- which is what makes "ssl_protocols TLSv1.2
    TLSv1.3 -> ssl_protocols TLSv1.3" one line instead of a diff of the whole
    TLS block.
    """
    if before == after:
        return None, None
    gone, arrived = set(before) - set(after), set(after) - set(before)
    return (_pairs(tuple(sorted(gone))), _pairs(tuple(sorted(arrived))))


def _pairs(pairs: tuple) -> str:
    if not pairs:
        return "(none)"
    return "; ".join(f"{k} {v}".strip() for k, v in pairs)
