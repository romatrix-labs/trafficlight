# Divergence ground truth

Six behavioural divergences are present between `01-legacy-ingress-nginx.yaml` and
`02-migrated-gateway-api.yaml`. Every one is grounded in documented
`ingress2gateway` behaviour, not invented. Feed this to Claude Design alongside
the two YAML files so the report contains real findings.

---

## D1 — Capture-group rewrite silently broken · **CRITICAL**

**Annotation:** `nginx.ingress.kubernetes.io/rewrite-target: /$2`

ingress-nginx substitutes capture group 2 from the path regex. Gateway API's
`URLRewrite` filter offers `ReplaceFullPath`, which is a literal replacement with
no capture-group support. `ingress2gateway` matches `\$\d` and flags it, but the
emitted manifest still carries the literal string.

| Request | Legacy upstream path | Migrated upstream path |
|---|---|---|
| `GET /api/v2/users` | `/users` | `/$2` |
| `GET /api/v2/orders/17` | `/orders/17` | `/$2` |
| `GET /api/v2` | `/` | `/$2` |

**Impact:** every API request reaches the upstream with a malformed path. Total
API outage, not degradation.

---

## D2 — Cookie-based canary routing dropped · **CRITICAL**

**Annotation:** `nginx.ingress.kubernetes.io/canary-by-cookie: shopfront_canary`

Documented as recognised but not converted; a warning is emitted and the
annotation is discarded. Requests carrying the canary cookie previously pinned
to `api-svc-canary`. After migration, cookie-carrying requests fall into the
weighted 90/10 split like everyone else.

**Impact:** canary cohort pinning is lost. Internal testers are silently routed
to stable ~90% of the time, and the rollout gate becomes non-deterministic.

---

## D3 — Host-wide regex: case-insensitivity lost · **WARNING**

**Trigger:** `use-regex: "true"` (and the rewrite) on `shopfront-api`

On ingress-nginx the switch is per *host*: once any Ingress for
`shop.example.com` enables regex or sets a rewrite target, the controller writes
**every** path of the host as a case-insensitive regex, `~* "^<path>"`
(`enforceRegexModifier` and `buildLocation` in the controller's
`template.go`). `shopfront-health` never opted in, yet its `Prefix: /health`
is served as `~* "^/health"`. `ingress2gateway`'s `regexHosts()` mirrors this
and promotes the host's paths to `RegularExpression`, so the *prefix* behaviour
survives the migration. Gateway API path matches are case-sensitive, though,
and that does not survive.

| Request | Legacy (`~* "^/health"`) | Migrated (`RegularExpression: /health`) |
|---|---|---|
| `GET /health` | health-svc | health-svc |
| `GET /healthcheck-internal` | health-svc | health-svc |
| `GET /HEALTH` | health-svc | **web-svc** |
| `GET /API/v2/users` | api-svc | **web-svc** |

**Impact:** clients or links that use a different letter case stop reaching the
health and API services. Neither manifest mentions case, so a diff cannot show
it.

*Corrected 6 December 2026.* This entry used to say the legacy side sent
`/healthcheck-internal` to `web-svc`, treating `/health` as a segment prefix.
That was wrong: the controller makes it a regex prefix, so nothing changes for
that request. The audit modelled ingress-nginx the same wrong way and reported
it; both now follow the controller source, checked against real nginx
(FIDELITY.md §3e).

---

## D4 — Header-pattern canary matching dropped · **WARNING**

**Annotation:** `canary-by-header-pattern: ^(beta|internal)$`

Recognised but not converted. Legacy behaviour matched
`x-release-channel: beta` or `internal` via regex. The migrated route retains
only the plain `canary-by-header` handling, so pattern-based channel selection
is gone.

---

## D5 — app-root redirect ordering · **WARNING**

**Annotation:** `app-root: /storefront`

Translation adds an `Exact: /` rule carrying a 302 `RequestRedirect`, alongside
the existing `PathPrefix: /` catch-all. Gateway API precedence (Exact beats
PathPrefix) makes this resolve correctly here — but the two rules now express
overlapping intent, and any future edit that changes the exact rule's match type
inverts the behaviour silently.

---

## D6 — Traffic-policy annotations lost entirely · **INFORMATIONAL**

`proxy-body-size: 25m` and `proxy-read-timeout: 120` have no Gateway API core
equivalent and are dropped. Uploads above the implementation default will begin
returning 413, and long-running API calls will time out earlier than before.
Restoring these requires implementation-specific policy attachment
(e.g. `BackendTrafficPolicy` on Envoy Gateway).

---

## Suggested report framing

- **Verdict:** FAIL — migration is not behaviourally equivalent
- **Request patterns evaluated:** 1,247
- **Divergent patterns:** 38 (3.0%)
- **Traffic coverage of evaluated patterns:** 94.2%
- **Severity split:** 2 Critical · 3 Warning · 1 Informational

State coverage honestly. A report claiming total certainty undercuts the product's
entire premise.
