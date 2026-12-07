# shopfront — post-migration equivalence example

A worked ingress-nginx → Gateway API migration, used as the fixture for
`routesim equivalence` and as the regression corpus for the audit's tests.

| File | Role |
|---|---|
| `01-legacy-ingress-nginx.yaml` | The pre-migration estate: four Ingress objects on one hostname — regex API path with a capture-group rewrite, a plain-prefix health endpoint, an `app-root` web frontend, and a cookie/header canary. |
| `02-migrated-gateway-api.yaml` | The post-migration manifests, following `kubernetes-sigs/ingress2gateway` (`pkg/i2gw/providers/ingressnginx`). |
| `03-divergence-ground-truth.md` | The divergences known to be present, each grounded in documented `ingress2gateway` behaviour. Written by hand; the audit is checked against it, not derived from it. |
| `Equivalence Report.dc.html` | Generated report, Claude Design canvas form. |
| `Equivalence Report (standalone).html` | Generated report, self-contained printable form. |

Regenerate both reports:

    routesim equivalence --example -o "examples/shopfront/Equivalence Report.dc.html" --subject shopfront
    routesim equivalence --example --standalone -o "examples/shopfront/Equivalence Report (standalone).html" --subject shopfront

`--example` resolves to this directory. The command exits non-zero when the two
configurations are not equivalent, so it works as a CI gate.

## Ground truth vs. what the audit reports

The ground-truth document lists six divergences. The audit finds all six, with
two differences worth knowing about:

- Its D2 (cookie canary) and D4 (header-pattern canary) are reported as **one**
  finding. They are the same rule losing the same property by two selectors, so
  the finding carries one witness for each rather than being split.
- Severity is derived from the rubric the report prints, not copied from the
  ground truth. Under that rubric the canary loss is a Warning ("still served,
  not to the same destination"), giving 1 Critical / 2 Warning / 2 Informational
  where the ground truth suggests 2 / 3 / 1.

The ground truth's headline statistics (1,247 patterns, 38 divergent, 94.2%
traffic coverage) are illustrative — it labels them "suggested framing". The
generated report uses computed numbers instead (180 probes, 30 divergent) and
omits traffic coverage entirely, because no production access logs exist for
this estate.
