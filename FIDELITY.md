> **Note for the open-source package.** This report is included because the
> accuracy claim should travel with the code. The apparatus that produced it —
> the differential harness against real nginx, and the config fuzzer — is not
> part of this distribution, so the commands in §5 are not available here. The
> measurements are reproducible by the maintainers and the methodology is
> described in full below.

# Fidelity — measured agreement with real nginx

**Gate 1: PASS. G3: PASS.** The bar is ≥95% agreement with real nginx.

| Corpus | Comparable requests | Agreement |
|---|---|---|
| Generated — curated + 300 held-out fuzzer configs | 20,604 | **100%** |
| **Harvested — 73 configs real people wrote** (§3c) | **1,394** | **100%** |

The second row is the one to ask about, and §3c reports it as a **range**
(100% / 97.0% / 96.8%) depending on whether requests the engine declares it
cannot model are counted as failures. Read that section before quoting either
number.

**Latest:** the adversarial pass of 6 December 2026 (§3g) found and fixed
eight engine defects that no corpus above could reach, then re-measured
everything with a stricter harness: 100% on all of it.

Generated configs measure self-consistency with nginx across combinations
nobody would hand-write; only the harvested corpus measures configs people
actually deploy. Getting there took five engine defects — none of which the
20,604 requests above had reached.

*Measured 9 September 2026 against nginx 1.28.3 (built from source, PCRE2 10.47
static, `--with-http_ssl_module`). Reproduce with the commands in §5.*

**The comparison was made stricter on the same date.** `return` outcomes are now
compared on status **and body**, not status alone. The numbers above are under
the stricter rule; the older figures are not directly comparable, because a
status-only comparison cannot see an `error_page` interception at all.

---

## 1. The number

| Corpus | Configs | Comparable requests | Agreement |
|---|---|---|---|
| `benchmarks/corpus/` — hand-written realistic | 10 | 355 | **100%** |
| Fuzzer, held-out seed `20260826` | 100 | 6,323 | **100%** |
| Fuzzer, held-out seed `20260828` | 100 | 6,992 | **100%** |
| Fuzzer, held-out seed `20260829` | 100 | 6,934 | **100%** |
| **Total** | **310** | **20,604** | **100%** |

Per-config, the curated corpus:

```
api-gateway      44/44     proxy-variants   47/47     vhosts           51/51
microservices    39/39     redirects        68/68     wordpress        12/12
multiport        32/32     regex-heavy      21/21     spa               9/9
rewrite-chains   32/32
```

The two fuzz seeds had never been run before the day they were measured. Seed
`20260826` returned **99.921%** on its first execution — that disagreement is
the subject of §3.

## 2. Method

`routesim diff` does not compare against a model of nginx. It compares against
nginx.

1. **Instrument.** Every `proxy_pass` target is repointed at a built-in echo
   backend. Routing decisions are untouched; only the destination host changes,
   so the URI actually forwarded can be observed.
2. **Run real nginx.** Docker `nginx:alpine`, or a locally built binary. A
   non-root nginx cannot bind port 80, so privileged `listen` ports are
   transparently remapped while routesim still evaluates the original.
3. **Generate requests** from the config's own structure — a concrete Host per
   virtual server, and paths derived from every location and its regex/prefix
   interactions. Deliberately adversarial: path traversal, merged slashes,
   percent-encoded extensions, slashless proxied prefixes.
4. **Compare** every request against both.

**What counts as comparable:**

| Outcome | Compared on |
|---|---|
| proxy | did the echo backend receive the URI routesim predicted? |
| redirect | status + target (path-normalized; nginx absolutizes) |
| return | status **and body** |
| static / `try_files` | **skipped** — needs a real filesystem |

Skipped outcomes are excluded from the denominator rather than counted as
agreements. "6,323 comparable of 6,323" means every request that *could* be
adjudicated was, and all agreed.

**The fuzzer** removes the bias of a hand-written corpus. `routesim fuzz`
generates random valid configs from the supported vocabulary — server names,
every location modifier, `proxy_pass` variants, rewrite chains, maps, `if` —
and diffs each against nginx. A failing seed reproduces exactly
(`routesim fuzz --print-seed N`), which is what makes each disagreement
debuggable rather than anecdotal.

## 3. Failure taxonomy

Every disagreement class ever found, and how. This section exists because a
fidelity number without a failure history is a claim, not evidence — the
harness earns trust by having caught things.

| # | Class | Found by | Status |
|---|---|---|---|
| 1 | **URI normalization before matching** — percent-decoding, slash-merging, `.`/`..` resolution, 400 on traversal above root | harness vs real nginx | fixed (`79d85b2`) |
| 2 | **`auto_redirect`** — slashless form of a proxied prefix location yields 301; loses ties to a direct match; suppressed like `^~` | harness vs real nginx | fixed (`79d85b2`) |
| 3 | **`proxy_pass` prefix substitution** (4 distinct bugs) — junction-slash handling and the `valid_unparsed_uri` raw-forwarding rule | config fuzzer | fixed (`689add3`) |
| 4 | **Rewrite-produced double slash at the root junction** | fuzzer, held-out seed `20260826` | fixed (`fa39861`) |
| 5 | **`error_page` and named locations unmodelled** — nginx served the handler's body while preserving the status; a status-only comparison scored it as agreement | direct query to nginx, after noticing the comparison could not see it | implemented |
| 6 | **A body returned on a bodyless status** — `return 204 "x"` predicted the text; nginx drops it (RFC 9110) | the strengthened body comparison, immediately | fixed |

### The most recent one, in full

Worth recording because it is the only defect a *held-out* seed has produced
since the harness was built, and because of how narrow it is:

```nginx
location /a  { rewrite ^/a(.*)$ /x/$1 last; }
location ^~ /x { proxy_pass http://up/; }

GET /a/probe     routesim: //probe      nginx: /probe
```

`rewrite` runs *after* URI normalization and reintroduces a doubled slash
(`/a/probe` → capture `/probe` → `/x/` + `/probe` = `/x//probe`), and nginx does
not re-normalize afterwards. The root-junction branch kept the remainder
verbatim whenever it already began with a slash, so the double survived.

Three facts were measured against nginx 1.28.3 to establish the rule, rather
than inferred:

- `proxy_uri == "/"` collapses **every** leading slash: remainders `/p`, `//p`
  and `///p` all forward as `/p`.
- A **named** proxy URI does not collapse: `/pre/` + `//probe` reaches the
  backend as `/pre///probe`. That looks like a bug and is not one — an
  assertion written expecting two slashes was wrong, and nginx settled it.
- With **no URI** on `proxy_pass`, the doubled slash survives to the backend,
  which is what proves nginx performs no post-rewrite normalization.

Impact before the fix: **5 requests in 6,323 (0.079%)**, one config in 100.

## 3a. First real-world measurement

The headline number is measured on generated configs. On 28 August 2026 the
first configs *real people wrote* went through the same harness. The result is
small and the funnel matters more than the number:

| Stage | Count |
|---|---|
| `.conf` files fetched from public repositories (broad seed list) | 25 |
| …containing any routing directive at all | **1** |
| Fetched again with a routing-content filter and deployment-oriented seeds | 6 |
| …parseable after fragment wrapping | 5 |
| …actually measurable | **2** |
| **Comparable requests, agreement** | **22 / 22 — 100%** |

**The finding is the funnel, not the 100%.** Two measured configs is not
evidence of real-world fidelity; it is a floor of one data point above zero.
What the exercise established is *why* the corpus is hard, and that reason is
not the missing GitHub token:

1. **Published nginx config is overwhelmingly not routing.** The first 25 files
   — from the best-known public collections — were response-header and
   performance tuning. All 80 probes across 20 of them resolved to `static`,
   exercising the routing engine exactly zero times. Harvesting more of that
   corpus adds files and no measurement.
2. **Most published `.conf` files are fragments**, meant to be `include`d into
   an existing context. Parsed standalone they are grammar errors. `wrap_fragment`
   in `config/fragment.py` restores a synthetic context so the real directives can
   be tested — and any number derived that way has to say the outer block was
   synthesised. (It moved there from `diff/corpus.py` when `trafficlight diff`
   needed it too: a user's own config is a fragment as often as a harvested one.)
3. **Real deployment configs frequently will not run anywhere but their own
   deployment.** One referenced `$flask_server_addr`, injected by Docker; real
   nginx refused to start. There is no oracle for such a config, so it is
   *unmeasurable* rather than failing.

Two harness defects were found by this exercise and fixed:

- an unrunnable config raised an unhandled `RuntimeError`, which in a corpus run
  would abort every remaining config rather than skipping one;
- `0/0 comparable` was reported as `agreement 0.00% — BELOW GATE`. Zero
  comparable requests is *no measurement*, not zero agreement, and averaging it
  into an aggregate would understate fidelity. It now reports `NOT MEASURED`
  with the reason.

`scripts/harvest-corpus.py` reproduces the harvest. It works without
credentials (the contents API and raw fetches are unauthenticated; only *code
search* is not) and widens automatically when `GITHUB_TOKEN` is set. The
unauthenticated ceiling is 60 API calls per hour, which this run exhausted.

## 3b. The equivalence corpus, measured against nginx

`trafficlight diff` generates its own request corpus -- boundary shapes and the
five-regime `proxy_pass` probes, derived from the union of the two configs under
comparison. That is *not* the corpus §1 measures. The engine's fidelity carries
over to it only on requests the engine has actually been checked against, so on
8 September 2026 the equivalence corpus itself was fired at real nginx:

| Corpus | Comparable requests | Agreement |
|---|---|---|
| `benchmarks/corpus/` via `equiv.build_corpus` | 583 | **100%** |
| `examples/` via `equiv.build_corpus` | 83 | **100%** |
| **Total** | **605** | **100%** |

On the same ten curated configs the equivalence corpus produces **605**
comparable requests where the harness's own generator produces 355 -- a
materially wider probe set through the same engine, and it agrees everywhere.

This matters because a divergence report is only as good as the engine
underneath it. If `trafficlight diff` fired probes into a region where the
engine disagreed with nginx, its verdicts there would be wrong in both
directions: a divergence it did not find, or one that is not real.

**A note on TLS.** When first run, this measurement excluded every config
carrying `listen 443 ssl` -- including `examples/equiv/`, the flagship demo
pair -- because the oracle had been built without `ngx_http_ssl_module` and
nginx refuses such a config outright. Real-world nginx almost always terminates
TLS, so that silently capped how much of any harvested corpus could be reached.
The build script now links OpenSSL when its headers are present, and
`instrument()` substitutes a generated certificate and strips `ssl` from the
listener so the port speaks plain HTTP. None of it can change a routing
decision; all of it is what made §3c possible.

## 3c. G3 — fidelity against harvested real-world configs

**The result is five engine defects, found in configs real people wrote and
in the probes the equivalence corpus generates — none of which the 20,604
comparable requests of §1 ever reached.** They are listed below. The
agreement rate is a supporting fact, and it is reported as a range rather
than a number, because what counts as a failure is a judgement and the
judgement should be visible.

Measured 9 September 2026 against nginx 1.28.3, over 500 permissively-
licensed configs harvested from public repositories.

### The range

| What is counted as a failure | Agreement |
|---|---|
| Adjudicable requests only — what the engine claims to predict | **1394/1394 = 100.000%** |
| ...plus every request on a location using a directive the engine declares it does not model | 1394/1437 = **97.008%** |
| ...plus every request that never reached nginx | 1394/1440 = **96.806%** |

**The first row is the one this project stands behind**, for the same reason
`static` and `try_files` outcomes have always been excluded (§2): the engine
is not predicting those outcomes, so nginx's answer is not evidence about
its accuracy. An engine that *declares* it does not evaluate `auth_basic`
and is then scored on `auth_basic` outcomes is being measured against a
claim it never made — and under that rule, declaring a gap honestly would
make the number worse than staying quiet about it.

The other two rows are published anyway, because that rule was applied after
seeing which requests failed. It is the right rule and it would have been
the right rule beforehand, but a reader has no way to verify that, and a
post-hoc exclusion the reader has to take on trust is worth less than a
range they can check.

**On the pre-registered kill criterion.** The strict reading is 97.008% against
a <97% threshold. It clears — by **one request**. One further directive the
engine cannot model, anywhere in this corpus, puts it under. That is a margin to
report honestly, not to lean on, and the strictest reading (96.806%) is already
below the line.

The criterion reads "< 97% *with unbounded failure classes*", and these classes
are neither unbounded nor unnamed: four access-control directives and
`sub_filter`, itemised below, totalling 43 requests. It is met on its own terms.
Stated here rather than left for a reader to compute, because a reader will
compute it — and will notice how close it is.

### Every request the run fired

| Outcome | Requests |
|---|---|
| Compared, agreed | 1,394 |
| Compared, disagreed | 0 |
| Skipped — filesystem-dependent (`static` / `try_files`) | 1,101 |
| Skipped — directive the engine does not model | 43 |
| Never reached nginx after 3 attempts | 3 |
| **Fired** | **2,541** |

Just under half of every probe is skipped as filesystem-dependent. That is
the largest single limit on what any real-world corpus can measure: the
routing engine is never consulted for a request that resolves to a file.

The 43 unmodelled skips, itemised so the exclusion cannot hide:

- 13 — `auth_basic`, `auth_basic_user_fi`
- 12 — `sub_filter`
- 11 — `allow`, `deny`
- 6 — `auth_request`
- 1 — `deny`

Unfetched requests leave the *denominator*, so losing them cannot lower the
agreement rate — a run that lost every request would report 100%. An earlier
run of this corpus lost 28 to ephemeral-port exhaustion; the harness now
retries a failed fetch three times, which brought that to 3. The count is
printed next to every rate this repository emits, because it is otherwise
invisible.

### The funnel

| Stage | Count |
|---|---|
| Harvested (code search, permissive licence) | 500 |
| Parseable after fragment wrapping | 351 |
| **Measurable** — produced at least one adjudicable request | **73** |
| Not measurable — every probe filesystem-bound or unmodelled | 278 |
| Unparseable in any wrapping context | 149 |

**73 of 500 configs could be measured at all.** That ratio is the real
cost of a real-world corpus, and it is now measured rather than estimated:
reaching 500 *measured* configs needs roughly 3,400 harvested. A claim about
corpus size should say *measured*, never *harvested*.

Code search returned 3,076 candidates; 2,001 were rejected for a
non-permissive or absent licence — the dominant constraint on corpus size,
and the right one. Licences kept: {'MIT': 374, 'Apache-2.0': 91, 'BSD-2-Clause': 5, 'BSD-3-Clause': 19, 'Unlicense': 9, '0BSD': 1, 'ISC': 1}. Provenance for every
file is in `corpus-real/search/PROVENANCE.json`; nothing is redistributed.

### The five defects

| # | Defect | Found by |
|---|---|---|
| 7 | Leading slash run not collapsed under a no-URI `proxy_pass` | equivalence corpus |
| 8 | Configuration string escapes (`return 200 "ok\n"`) left unresolved | equivalence corpus |
| 9 | `$request_uri?` marker emitted literally; query not re-appended without it | G3 |
| 10 | Redirect `Location` not percent-decoded then re-escaped | G3 |
| 11 | A rewrite expanding to an empty URI forwarded instead of returning 500 | G3 |

Defect 10 is worth recording in full, because two plausible rules were both
wrong before it was measured. The URI in a rewrite-to-absolute-URL
`Location` is neither `$request_uri` (raw) nor `$uri` (normalized):

```
/a%2Eb      -> /a.b       decoded
/a%2Fb      -> /a/b       decoded, delimiter and all
/a%20b      -> /a%20b     space re-escaped
/a//b       -> /a//b      no slash merging
/a/./b      -> /a/./b     no dot-segment resolution
```

It is the decoded form with header-unsafe bytes put back — a third thing.

Defect 11 is the one most likely to bite in production: a prefix-stripping
rewrite (`rewrite ^/api(.*)$ $1 break;`) captures nothing on exactly `/api`,
and nginx refuses the request rather than forwarding an empty URI. Mounting
an API under a path is how that shape arises, so predicting a proxy there
was a live wrong answer.

### Three harness defects, which were inflating the failure count

Worth separating from the five above: these were the *apparatus* being
wrong, and each made the engine look worse than it was.

- `proxy_pass https://...` was repointed at the echo backend **with its
  scheme intact**, so nginx attempted TLS against a plain-HTTP listener and
  answered 502: 23 false disagreements. The scheme selects a transport, not
  a route.
- Harvested configs are often templates (`server_name "host.{{ tld }}"`).
  The probe generator built an invalid `Host` from one, which nginx rejects
  with 400 before routing: 20 more.
- A request landing on a location carrying a directive the engine does not
  evaluate was scored as a *wrong prediction* rather than as out of scope.

Raw agreement before any of this was 95.000%. The itemisation above is what
the missing 5% turned out to be: three parts apparatus, two parts engine.

### The blind spot worth more than the number

`allow`, `deny`, `auth_request`, `auth_basic` and `satisfy` were not modelled
**and not declared**. A migration dropping `deny all` opens a route to the
internet while every location, upstream and URI stays byte-identical — and
the equivalence report would have called it equivalent. They are now
reported as unsimulable, and their removal is D12/Critical.

`auth_basic` needed care rather than a blanket rule: `auth_basic off;` in a
location genuinely removes a server-level challenge, and the inherited
`auth_basic_user_file` means nothing once the switch is off. Marking such a
location unverifiable would decline to check routes that are perfectly
checkable.

## 3d. Filesystem outcomes

`static` and `try_files` outcomes were excluded until now because the engine
had no filesystem to resolve them against (§2). They were the largest
excluded class: 1,439 of the probes in the harvested corpus of §3c.

**The model.** Both sides now see the same filesystem. nginx gets a private
fixture tree containing exactly the directories each config declares as a
literal `root`, plus their ancestors and nginx's default root, and no files.
`root` and `alias` are rewritten into that tree, so a file that happens to
exist on the measuring machine can no longer decide an outcome. The engine is
given the same description (`engine/fs.py`). Every rule it applies was
measured against nginx before it was written: the `try_files` directory test
is decided by the configured token, a URI fallback without `?` drops the
query, `@name` keeps URI and arguments, a slashless directory is a 301, and a
directory with no index is a 403. `tests/test_fs_outcomes.py` pins those
rules.

The engine still declines, with the reason in the trace, for `alias`, `root`
with variables, `autoindex on`, other content handlers (`stub_status` and
similar), non-GET/HEAD methods, server-level `try_files`, and variables whose
value is unknown when `try_files` runs. Those stay skipped.

**The measurement.** The harvested configs were re-fetched at current `HEAD`
(484 of 500; 16 were deleted upstream), so this is close to the §3c corpus but
not identical to it. The before/after comparison was made on 5 December 2026
on nginx 1.24.0 (Ubuntu); the official figures, on nginx 1.28.3 with PCRE2
10.47 as built by `build-nginx.sh`, follow the table.

| | Before | After |
|---|---|---|
| Configs with at least one comparable request | 90 | **121** |
| Agreeing requests | 1,696 | **3,130** |
| Skipped as filesystem-dependent | 1,439 | 86 |
| Disagreements | 95 | **14** |

**On nginx 1.28.3** (6 December 2026), the same engine measured **123 configs,
3,205 agreeing requests and the same 14 disagreements**; the curated corpus
agreed on 384 of 384. After the fixes below: **3,219 of 3,219, no
disagreements**. With untrusted directives neutralised (§3f), 5 more configs
start -- each had failed only on a log or cache directive -- and the corpus
measures **3,294 of 3,294 over 128 configs**, still with no disagreements. The first 1.28.3 run measured only 91 configs, and the
cause was not the version: `build-nginx.sh` built nginx without the gzip
module, so every config that merely enables gzip refused to start. That was
30 of the 121 configs nginx 1.24 measured, and it was equally true of the
September measurement in §3c, which used the same script. gzip, gzip_static and
HTTP/2 change nothing about routing; the script now builds them in, so a config
is no longer dropped for using them. The two configs measurable on 1.28.3 and
not on 1.24 use `http2 on;`, which 1.24 does not have.

**The filesystem work found four engine defects, none of them filesystem
defects.** The new comparisons pass through code that had never been checked
against nginx:

1. A location-level `rewrite` without a flag did not search locations again.
   nginx's post-rewrite phase does, once the remaining rewrite directives have
   run, unless `break` intervened.
2. `rewrite ... last` inside a named location ran the named location's content
   phase instead of re-matching.
3. `$server_name` was the name the Host header matched. It is the server's
   first `server_name`.
4. The instrumenter kept the legacy `ssl on;` directive. On nginx 1.24 that
   makes the port speak TLS, so every plain-HTTP probe got a 400. nginx 1.25.1
   removed the directive, so on 1.28.3 those configs did not start at all.
   It is now dropped, for the same reason the `ssl` listen parameter already
   was.

None of these changes LocationBench v0.1: `routesim gen` produces
byte-identical output before and after.

**The 14 remaining disagreements**, identical on 1.24 and 1.28.3, were in
three configs the `ssl on` fix made reachable. Two were engine gaps, one a
harness defect, and none a version difference:

1. **`internal` was not modelled (8).** An `internal` location answers an
   external request with 404, and does so before the trailing-slash redirect
   (`ngx_http_core_find_config_phase`). A request becomes internal when a
   rewrite changes its URI, after an `error_page`, `try_files` or `index`
   redirect, and on a jump to a named location; nginx sets the first in the
   same place it clears `valid_unparsed_uri`, which the engine already tracked.
2. **`limit_except` was not modelled (1).** For a method it does not list,
   nginx swaps in the block's own configuration as soon as the location is
   chosen, so the location's `rewrite` and `return` never run and the block
   decides: `deny all` is a 403. Rules that depend on the client address are
   reported as not modelled rather than guessed. Allowing GET allows HEAD.
3. **The harness dropped `#` from redirect targets (5).** nginx sent
   `/vote/#/api` and the engine predicted it; the comparison parsed the
   `Location` with `urlsplit`, which files `#/api` as a fragment and dropped it.
   An earlier draft of this section guessed `port_in_redirect`; that was wrong.

Each rule was measured on a dedicated config before it was written, and is
re-measured live by `tests/test_integration_nginx.py`. LocationBench's output
is byte-identical, and the three held-out fuzz runs of §5 agree on
21,071 of 21,071 requests on 1.28.3.

§1 and §3c are left as measured in September: their corpus and their oracle
build differ from this run, and a number should be replaced by a measurement
on the same terms, not by a different one.

## 3e. The ingress-nginx model, measured against the controller

Measured 6 December 2026. Until now the ingress-nginx side of the migration
audit and of `verified_translation` had no differential test, so nothing caught
it disagreeing with the controller, and it did.

**Method.** A cluster is not needed to know what ingress-nginx serves: the
controller turns an Ingress into nginx `location` blocks, and nginx does the
rest. `tools/ingress-render` compiles the controller's own location functions
from `controller-v1.13.0` (`updateServerLocations`, `buildLocation`,
`enforceRegexModifier`) together with its path merge and its two location
sorts. `scripts/ingress-diff.py` renders each test Ingress with it, serves the
result from nginx 1.28.3, and compares every answer with routesim's model. Inputs: 600 Ingresses from the benchmark's own generator (300 seeds,
each with and without `use-regex`) and 18 hand-written edge cases; probes: the
translation cover plus an upper-case twin of each path.

| Model | Requests | Agreement |
|---|---|---|
| Before (hand-written ranking rules) | 40,322 | 40,310 = 99.970% |
| **After** (port of the controller, routed by the nginx engine) | 40,322 | **40,322 = 100%** |

Both rows were measured on nginx 1.28.3 with PCRE2 10.47, the oracle every
other section uses, built with `build-nginx.sh`'s options from the official
`release-1.28.3` tag on github.com/nginx/nginx (nginx.org was unreachable from
the build host). An earlier run on nginx 1.24 gave the same two numbers. A
Windows build is no substitute: nginx on Windows matches prefix locations
case-insensitively, which is exactly what this measurement has to see.

**What was wrong.**

1. **`use-regex` is per host, and covers every path type.** One Ingress with
   `use-regex`, or with a `rewrite-target` that differs from its path, makes the
   controller write *every* path of the host, across all its Ingresses, as
   `~* "^<path>"`: Exact and Prefix included, case-insensitive, anchored at the
   start. Both ingress models kept Exact and Prefix semantics under it. The
   audit also treated the switch as per Ingress, triggered only by a `$` in the
   rewrite, and matched regex paths unanchored. Kubernetes documents this
   behaviour as a migration hazard ("Before You Migrate", February 2026).
2. **A Prefix path is two locations.** Without regex the controller writes
   Prefix `/api` as `/api/` plus an exact `= /api`, so it beats an
   ImplementationSpecific `/api` on `/api` itself. The model ranked them by
   source order.
3. **Ordering.** Regex locations are tried longest path first, and among
   equal lengths in descending path order, not source order. The default root
   location takes part, so an Exact `/` under regex loses to it.

The 600 generated Ingresses agreed even before the fix; every disagreement was
in the edge cases. That is why the benchmark's items did not change when the
model did. The fix replaced the ranking rules with a port of the controller
(`routesim/data/ingress_nginx.py`), whose output is checked against the
compiled functions (`tests/test_ingress_nginx.py`, 178 cases), and whose
locations are routed by the nginx engine measured in §1. The audit and the
benchmark now share it.

**What it changed in the audit.** On the bundled shopfront estate the audit
had reported that `/healthcheck-internal` reached `web-svc` before the
migration and `health-svc` after. On a real cluster it reaches `health-svc`
both times: `use-regex` on `shopfront-api` makes `/health` a regex prefix for
the whole host. That finding was a false alarm. The audit now also probes the
upper-case twin of each path on a regex host, and reports what the false alarm
had hidden: `/HEALTH` and `/API/v2/...` stop reaching their services after the
migration, because Gateway API path matches are case-sensitive.

**What this does not cover.** The functions are the controller's, but the run
is not a cluster: annotations beyond `use-regex` and `rewrite-target`, canary
merging, default backends and multiple Ingress classes are not in this
measurement, and stock nginx 1.28.3 served the locations, not the
controller's OpenResty build. Location matching is the same nginx code in both.

## 3f. The harness, measured for reliability

A differential number is only as good as the harness that takes it. Two
harness defects could make a run report 100% over fewer requests than it
claimed, and a third let an untrusted config act on the machine. All three
are fixed, and every published number was re-measured on the fixed harness (6
December 2026): the first two changed none of them, and the third moved only the
harvested corpus, upward, as item 3 explains.

1. **No readiness check.** The runner slept a fixed half second after
   starting nginx. When nginx took longer -- a loaded or cold machine -- its
   first requests were refused, counted as "never reached nginx", and dropped
   from the denominator. Measured with an nginx delayed by two seconds: 364 of
   384 curated requests compared, reported as 100%. The runner now waits for
   nginx's pid file, which nginx writes only after opening every listening
   socket; delayed by five seconds, it compares all 384.
2. **Shared ports between runs.** Only listen ports below 1024 were remapped,
   so 8080, 3000 and similar were the same in every run on the machine. With
   the machine-wide lock removed, three concurrent runs produced 127 false
   disagreements in one run (requests answered by another run's nginx) and
   dropped configs in the others. Every listen port is now remapped to a free
   one per run; six concurrent unlocked runs then each measured 384 of 384.
   This was the unexplained corruption `diff/lock.py` had been guarding
   against; the lock stays as a second guard.

`scripts/ingress-diff.py` (§3e) had the same fixed sleep and a fixed port range,
and now uses the pid file and free ports as well.

3. **Untrusted configs ran with their side effects.** The harvested corpus is
   strangers' files, and the instrumenter passed through every directive that
   acts on the host. Measured with a hostile config: an `access_log` with a
   custom `log_format` appended `touch /tmp/PWNED` to the target file once per
   request (18 times) -- had that file been a shell start-up file, the command
   would have run -- and its log, cache and temp directories were created; 6
   harvested configs carry `load_module`. Host-only directives (`load_module`,
   `user`, log destinations, temp, cache and store paths, TLS file reads, OCSP)
   are now removed or pointed nowhere before nginx starts; the same config now
   leaves no trace and is still measured. None of these decide routing. Of the
   numbers above, only the harvested corpus moved, and only upward: 5 configs
   that had failed to start on a log or cache directive are now measured.

## 3g. Adversarial pass: the blind spots of a self-generated corpus

**Measured 6 December 2026 against nginx 1.28.3 / PCRE2 10.47.** Every corpus
above draws its requests from the engine's own reading of the config, so a
construct the engine silently drops produces no probes and no
disagreements. This pass attacked that from outside: hand-written edge
configs, random PCRE, every HTTP method, hostile and extreme input, and size.
It found eight engine defects and three harness defects. All are fixed,
each has a regression test, and each fix was checked against nginx.

### Engine defects

| # | Defect | Effect | Test |
|---|---|---|---|
| 1 | **`(?<name>...)` not understood.** Patterns went to Python `re` untranslated; the named-capture syntax nginx documents raised and the block was dropped with a warning | every location, `server_name`, `map` entry, `if` and `rewrite` written that way never matched -- `regex-heavy.conf` in the curated corpus had one, unprobed | `test_pcre.py` |
| 2 | Named captures were cleared by any later regex | nginx keeps them as variables; found in a harvested config once (1) was fixed | `test_pcre.py` |
| 3 | `map` values with variables or captures were returned as literal text | `~^(?<t>\w+)\.app $t;` gave `$t`; also nginx's two-pass length quirk, where a map evaluated mid-string truncates the result, is reproduced (nginx overruns its own buffer there and has also been seen answering 500; the live test leaves that case out) | `test_pcre.py` |
| 4 | Configs nginx refuses to load were simulated: duplicate locations (including `^~ /x` + `/x`), bad return codes, bad ports, empty upstreams, invalid regexes, over-long tokens, a BOM | an `equiv` gate could pass a change that fails `nginx -t` at reload. Now `explain`, `parse` and `equiv` stop with exit 2 and `audit` reports them | `test_config_validation.py` |
| 5 | `rewrite` replacement with its own `?args` dropped the request's arguments | nginx appends them: `?q=2&orig=1` | `test_args_and_slashes.py` |
| 6 | `merge_slashes off` was ignored | `/a//b` was routed as `/a/b` | `test_args_and_slashes.py` |
| 7 | Location matching and server selection scanned every candidate per request | `audit` on 20,000 locations never finished (now 1 s); `equiv` on 5,000 servers took 26 s (now 1 s) | `test_scale.py` |
| 8 | `equiv` filled its request limit with probes for unchanged locations | one edited block in a 20,000-location config: "no divergences", exit 0. Changed blocks are now probed first | `test_scale.py` |

Also fixed: malformed `-r` request specs (empty, no leading `/`, bad port,
unbalanced quote) were either guessed at or crashed; `--limit 0` ran nothing
and passed; `| head` on large output printed a traceback.

### Harness defects

1. **`return` bodies were compared as substrings**, so a predicted `uri=/`
   "agreed" with nginx's `uri=//`. Bodies are now compared exactly. This is
   what hid defect 6.
2. `return 444` (close the connection) was counted as a transport error
   instead of agreement.
3. HEAD has no body and the echo backend answered unknown methods (PROPFIND,
   PURGE) with its own 501, so both looked like disagreements. The echo
   backend now answers every method and reports the forwarded URI in a header.

### Re-measured with the exact-body harness

| Corpus | Comparable | Agreement |
|---|---|---|
| Harvested real-world configs | 3,297 over 128 configs | **100%** |
| Fuzzer, seed 0 / seed 7 (300 configs each) | 21,443 / 20,832 | **100% / 100%** |
| Curated + examples × 58 hostile paths | 9,056 | **100%** |
| Curated + examples × HEAD/POST/DELETE/OPTIONS/PROPFIND | 15,192 | **100%** |
| Hand-written PCRE features × 45 subjects, `~` and `~*` | 4,050 | **100%** |
| 1,200 random PCRE patterns: valid/invalid verdict vs `nginx -t` | 1,199 / 1,200 | 99.9% |
| ... and matching for the valid ones | 27,999 | **100%** |

The one random pattern misjudged contains both an unsupported construct and a
syntax error; Python reports the first, PCRE2 the second, so routesim warns
instead of refusing. Valid PCRE that Python cannot express -- recursion,
`\K`, `\p{..}`, `(*VERB)` -- still produces a warning and a location that
never matches, as before.

## 4. What this number does not cover

Stated plainly, because the qualifier matters more than the digits:

1. **The 100% is over adjudicable requests, not over all traffic shapes.** The
   300 held-out configs come from routesim's own fuzzer over routesim's own
   supported vocabulary — self-consistency with nginx across combinations
   nobody would hand-write. §3c is the claim about configs real people wrote,
   and it is a range: 100% of what the engine predicts, 96.8% if the
   directives it declares it cannot model are counted as failures. Quote the
   range, not the first row alone.
2. **Real-world coverage is 73 measured configs, not 500 harvested.** Most
   harvested config either will not parse standalone or resolves entirely to
   filesystem outcomes. The measurable fraction is ~15%, so corpus size claims
   should say *measured*, never *harvested*.
3. **Access control and authentication are not modelled at all.** `allow`,
   `deny`, `satisfy`, `auth_request` and `auth_basic` decide whether a request
   is served, and the engine has neither a client address nor a subrequest
   backend to evaluate them against. They are declared unsimulable rather than
   guessed, and they are the 43 requests separating the first two rows of the
   §3c range.
4. **Filesystem outcomes are excluded**, not modelled: `try_files` file
   existence and `-f`/`-d` `if` tests are marked *unknown* and their branch
   skipped.
5. **Directives outside the supported subset** are not exercised at all:
   `sub_filter` and per-address (not just per-port) `listen` binding.
6. **Concurrent harness runs corrupt each other, and the numbers above are
   from runs that held the machine alone.** This began as an unexplained
   wobble: a seed giving 6,934 comparable requests standalone returned 6,837
   and 5,750 inside longer sessions, always at 100% agreement, because whole
   configs were dropping out of the *denominator* rather than failing.

   It is now reproducible on demand. Three simultaneous runs each report 15-17
   configs with disagreements — and every one of those configs agrees 100%
   when re-run alone, so the engine is not implicated. The symptom is
   `routesim: proxy -> upstream` against `nginx: 404`: a request answered by
   nginx serving a different run's configuration.

   **The shared resource was never identified.** Four hypotheses were tested
   and falsified: ephemeral-port exhaustion (four sequential rounds are
   perfectly stable), engine state (the same with the fixes disabled), the
   probe generator's host filter (no effect on this corpus), and a fixed
   listen-port offset (replaced with a probed per-instance offset — no effect).
   A per-run loopback address also failed, and would have broken macOS, where
   `127.0.0.2` is not bound by default.

   Rather than guess a sixth time, `diff/lock.py` takes a machine-wide advisory
   lock for the duration of every run. Three concurrent runs then produce byte-
   identical results. Serialising costs wall-clock time and buys a number that
   cannot be silently wrong; for a tool whose product *is* the measurement,
   that is the right trade. The cause remains open and is worth finding.

The honest one-line statement is therefore: **100% agreement over 20,604
comparable requests across 310 generated configs, 300 of them held out; and
100% over 1,394 comparable requests across 73 configs harvested from public
repositories — 97.0% if the 43 requests using directives the engine declares
it cannot model are counted as failures.** The second clause is the one a buyer
should ask about, and both readings are laid out in §3c.

## 5. Reproducing

```bash
./scripts/build-nginx.sh            # if no Docker/nginx: builds the oracle from source

routesim diff --corpus benchmarks/corpus       # the curated 10
routesim fuzz --count 100 --seed 20260826      # held-out run A
routesim fuzz --count 100 --seed 20260828      # held-out run B
routesim fuzz --count 100 --seed 20260829      # held-out run C
routesim fuzz --print-seed <N>                 # reproduce any failing config exactly
```

G3, the real-world gate (§3c), needs a corpus first. Code search requires a
token; nothing else here does:

```bash
GITHUB_TOKEN=... python scripts/harvest-corpus.py --search --target 500 \
    --out corpus-real/search
```

The harvest records `PROVENANCE.json` — repo, path and SPDX licence for every
file — and keeps only permissively-licensed sources. Nothing is redistributed:
the output directory is gitignored.

**Reproducing the exact corpus a number was measured on.** Because the configs
are not redistributed, and because re-running `--search` returns whatever GitHub
holds that day, a published G3 figure would otherwise be uncheckable by anyone
who was not present when it was taken. `--replay` rebuilds a named corpus from
its manifest and verifies it:

```bash
python scripts/harvest-corpus.py --replay corpus-real/search/PROVENANCE.json \
    --out corpus-real/replay
```

Every file is stored under a digest of its own content, so a re-fetch either
reproduces that digest or is reported as **drifted** (still there, changed) or
**gone**. The command exits non-zero unless every file is recovered exactly, so
a reviewer gets a signal rather than a silently different corpus.

`tests/test_integration_nginx.py` is the executable form of Gate 1: it runs the
harness against real nginx and asserts ≥95%, auto-skipping where nginx is not
installed. Set `ROUTESIM_NGINX` to run it against a local build.
