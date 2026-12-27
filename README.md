# Trafficlight

**Find out whether an nginx config change routes traffic differently, before you deploy it.**
`nginx -t` tells you a config parses. Trafficlight tells you which requests now
go somewhere else: every changed route, classified by severity, with a witness
request for each. It also finds shadowed and unreachable `location` blocks, and
traces a single request through server, location, rewrites and upstream.

```
trafficlight diff old.conf new.conf      # what changes about routing
trafficlight audit nginx.conf            # shadowed / unreachable routes
trafficlight explain nginx.conf "GET /api/users -H Host:example.com"
```

Built on the `routesim` engine, which is included in this package (the
`routesim` command uses the same code). Examples below show both commands.

```
$ routesim explain -c nginx.conf -r "GET /api/v2/users -H Host:api.example.com"

SERVER
  → line 14   server_name api.example.com
LOCATION
  → location /api/   (line 24)
  rule: longest prefix
OUTCOME
  PROXY → http://api_pool/v2/users
  URI to backend: /v2/users
```

```
$ routesim audit -c nginx.conf

[warning] regex-shadow  location /api/  (server line 20)
    paths under '/api/' matching location ~ \.php$ are handled by the regex,
    not this prefix (use `^~ /api/` to suppress regex matching)
    example: /api/probe.php  -> location ~ \.php$
```

```
$ trafficlight diff old.conf new.conf

  Analyzed 90 requests · 100.0% match-edge coverage (9/9 match edges)

  ✗ D3   location /api/
        upstream uri path changed  / -> /api/
        17 requests affected, 15 distinct shapes
        witness: GET /api/ Host: shop.example.com

  ✗ D12  location /admin/
        behaviour-bearing directive dropped  auth_request subrequest authorisation -> (dropped)
        10 requests affected

  13 divergences · 7 critical · 3 high · 1 medium · 2 low · exit 1
```

## `trafficlight diff` — will this change route traffic differently?

A config diff is readable. Its *effect* is not. `nginx -t` checks syntax,
linters check style, policy engines check declared intent — none of them
evaluate behaviour.

`trafficlight diff` generates a request corpus from the **union** of two
configs, resolves every request against both, and classifies each difference
D1–D12 by severity ([TAXONOMY.md](TAXONOMY.md)). It exits non-zero at or above
`--gate` (default: high), so it drops into CI unchanged — `action.yml` in this
package is a ready GitHub Action.

Two things it will not do:

- **It will not say "no divergences."** It says *"no divergences across 90
  requests covering 100% of match edges"*. The corpus is what makes the claim
  checkable, coverage is a proxy for adequacy rather than a proof of it, and
  match edges no request reached are listed rather than folded into the pass.
- **It will not guess.** `auth_request`, `mirror`, `sub_filter`, `*_by_lua_*` —
  directives whose effect cannot be statically evaluated are reported under
  **Not verified**, on both sides. So is any variable the engine cannot
  determine (a `geo` lookup, a GeoIP module variable) when it decides where a
  request goes, any edited `if`, `rewrite` or `map` entry that no generated
  request satisfied, such as a condition on `User-Agent`, and any edited
  directive this tool does not evaluate, such as `proxy_cache`. Only logging
  directives are ignored. **Not verified alone does not fail the gate** unless
  you pass `--strict`, which also exits 1 when an edit could not be verified.
  Removing an unevaluated directive is D12 and Critical, because
  the size of that change is unknown and scoring it as equivalent would be
  wrong in the only way that matters.

It also accepts the config you actually have: most nginx configuration is an
`include` fragment, and one parsed standalone is a grammar error. Fragments are
wrapped in the shallowest context that parses, and the report names what it
invented — a verdict derived from a synthesised `server` block describes the
wrapped configuration, not the file as deployed. Relative includes resolve
against the directory holding `nginx.conf`, or the fragment's own. A missing
stock file (`mime.types`, `fastcgi_params` and similar) is named in the report
and skipped; any other missing include stops the run unless you pass
`--allow-missing-includes`.

`trafficlight` and `routesim` are the same code: `trafficlight diff` is
`routesim equiv`, and both dispatch into one engine. Two front doors, one model
of nginx location precedence.

## Why you can trust the answer

**100% agreement with real nginx 1.28.3 on every comparable request: 21,455
over 310 configs, 300 of them random and held out, and 3,294 over 128
real-world configs taken from public GitHub repositories.**

That is not a claim about careful coding. Every semantic here was ground-truthed
by firing the same request at both this simulator and a real nginx and comparing
what the backend actually received. Several behaviours were *discovered* that
way rather than implemented from the docs — URI normalization before matching,
`auto_redirect`, the `proxy_pass` junction-slash rules, and the
`valid_unparsed_uri` raw-forwarding rule.

The most recent fidelity bugs were found in December 2026 by the real-world
configs -- `internal` locations and `limit_except` -- and are written up, with
their ground-truthing, in the fidelity report, together with two defects in the
test harness itself that could have made a run report 100% over fewer requests
than it claimed. Every number above was re-measured after those fixes.

## What it models

The 90% of nginx that causes real incidents:

- **`server` / `listen` / `server_name` selection** with correct precedence:
  exact → longest leading-wildcard → longest trailing-wildcard → first regex →
  default server.
- **`location` matching** with full precedence: `=` → `^~` (which suppresses
  regex) → regex in source order → longest prefix. *This is where most
  shadowed-route bugs live.*
- **`rewrite`** (`last` / `break` / `redirect` / `permanent`, the 10-cycle
  limit), **`return`**, **`try_files`**, and **`proxy_pass` URI semantics** —
  the trailing-slash prefix substitution is a top-5 real-world footgun and is
  modeled exactly.
- **URI normalization** exactly as nginx does it *before* matching:
  percent-decoding, slash-merging, `.`/`..` resolution, and 400 on traversal
  above root. This is a security surface: prefix restrictions that look
  airtight often aren't.
- **`error_page`** — including the rule that catches everyone: without `=` the
  original status is *preserved* and only the body comes from the handler.
- **Named locations** (`@name`), reachable only by internal redirect, and
  **`internal`** locations, which answer an outside request with 404.
- **`limit_except`**: a method it does not list is refused by a `deny all`
  block before the location's own `return` runs. Rules that depend on the
  client address are reported, not guessed.
- **`auto_redirect`**, **`map`**, basic **`if`**, upstream resolution.

The parser is not hand-rolled: routesim builds on
[crossplane](https://github.com/nginxinc/crossplane), nginx's own config parser.
The engineering is in the decision engine on top of the AST.

## Install

```bash
pip install nginx-trafficlight
# or, from source:
pip install git+https://github.com/romatrix-labs/trafficlight
```

## Commands

| Command | What it does |
|---|---|
| `routesim explain -c CONF -r "GET /path -H Host:x"` | Trace one request: server → location → transform chain → outcome. `--json` for machine output. |
| `routesim audit -c CONF` | Find shadowed / unreachable routes. Exits non-zero on findings — CI-friendly. |
| `trafficlight diff OLD.conf NEW.conf` | Behavioural diff of two configs, classified D1–D12. `--gate` sets the blocking severity; `--strict` also fails on edits it could not verify; `--json` emits a report with a witness request per finding. Also `routesim equiv`. |
| `routesim parse -c CONF` | Dump the normalized config model as JSON. |

## Not modelled

Filesystem-dependent outcomes are reported as unresolved by default: the CLI
has no filesystem to consult. From Python, `try_files`, static files and
directory indexes can be resolved against a declared set of directories
(`routesim.engine.fs.VirtualFS`); `alias`, `autoindex` and roots built from
variables are still declined. `-f`/`-d` `if` tests are marked *unknown* and
their branch skipped. Also not modelled: `sub_filter`, per-address `listen`
binding, and access rules that depend on the client address. `geo` is evaluated
for one client only, the one outside every listed range.

`trafficlight diff` declares these rather than guessing at them: anything it
could not evaluate appears under **Not verified** in the report, and is never
counted as evidence of equivalence.

## Licence

Apache-2.0.

This package is the open core of a larger private system. The differential
harness that produces the fidelity number above, the benchmark, and the
post-migration equivalence audit are not part of this distribution.

## Audit ingress-nginx manifests before migrating

```
trafficlight audit --ingress k8s/                     # a folder: every *.yaml / *.yml in it
trafficlight audit --ingress values.yaml              # Helm values, as written
trafficlight audit --ingress k8s/*.yaml --json --gate critical
kubectl get ingress -A -o yaml | trafficlight audit --ingress -   # a live cluster
helm template ./chart | trafficlight audit --ingress -            # a Helm chart
```

Lists every `nginx.ingress.kubernetes.io/*` annotation that does not carry over
to the Gateway API on its own (snippets, auth, IP allow-lists, capture-group
rewrites, `use-regex`, cookie canaries, body-size limits, ...), ranked by
severity. Annotations that translate cleanly are left out. The catalogue covers
all 137 annotations ingress-nginx v1.15.1 defines (its docs and its code), and
statuses are checked against a named Gateway API release, printed with every
report.

It never prints an all-clear for input it did not read: unreadable files are
listed and the exit code is 2, and Helm templates are listed as skipped until
you render them and pipe them in. Exit 1 means a finding at or above `--gate`
(default: high). This is a static check: it tells you what needs a decision,
`trafficlight diff` proves the result.

Annotations in Helm values files are read as they are written: chart defaults
and other values files are not merged in, and a block is reported even if its
Ingress is switched off. `helm template` or a live cluster gives the exact
result. Settings in the controller's own ConfigMap are not audited, so check
those by hand.
