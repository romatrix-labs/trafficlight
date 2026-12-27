# The divergence taxonomy — D1 to D12

`trafficlight diff` does not report *that* two configurations differ. A textual
diff already does that, and it is the reason config review does not work: the
diff is readable and its effect is not.

Every difference this tool finds is assigned one of twelve classes and a
severity. That matters for one practical reason: **an unclassified diff is
noise, and a CI gate that fires on noise gets switched off in a week.** The
gate's policy is expressed in these classes (`--gate high` blocks on Critical
and High), so a team can block on routing changes while letting a timeout tweak
through.

| Class | Name | Severity | What it means |
|---|---|---|---|
| D1 | Location match changed | Critical | A different `location` block handles the request, and it is not present on both sides |
| D2 | Upstream target changed | Critical | Same terminal action, different backend: another name, another scheme, or other servers behind the same `upstream` name |
| D3 | Upstream URI path changed | Critical | Same backend, different path forwarded to it |
| D4 | Rewrite chain changed | High | The URI is transformed differently on the way |
| D5 | Terminal action changed | Critical | proxy ↔ return ↔ redirect ↔ static, or a changed status/body/target |
| D6 | Precedence reorder | High | Both configs declare both locations; the *winner* changed |
| D7 | Newly unreachable location | Medium | A block that used to serve traffic now never does |
| D8 | Newly reachable location | Medium | A block that never served traffic now does |
| D9 | Header mutation changed | Medium | `add_header` / `proxy_set_header` and friends differ |
| D10 | Timeout / buffer / limit changed | Low | Not routing, but a client notices. Load-balancing method and weights are here too |
| D11 | TLS or SNI binding changed | High | The listener, certificate, or which server block answers |
| D12 | Behaviour-bearing directive dropped | Critical | Something the engine cannot evaluate was removed |

### When D1 and D6 drop to Low

Splitting `/api/upload` out of `/api/` to raise its body limit moves that path
to a new location by design. If the request still gets the same terminal action,
upstream, URI, status and rewrites, and every directive this tool does not
compare is the same on both sides, the finding is reported as *same handling*
with severity **Low**. Anything that did change, such as the limit or a
header, is still its own finding (D9, D10, D11). A region that could not be
verified never qualifies.

## The four classes worth explaining

### D3 — the one-character change that moves every request

```nginx
location /api/ { proxy_pass http://api/; }   # before
location /api/ { proxy_pass http://api;  }   # after
```

The diff is one character. With the trailing slash, nginx replaces the matched
prefix: `/api/users` reaches the backend as `/users`. Without it, the raw URI is
forwarded: `/api/users`. Every request through that location now arrives
somewhere else, and nothing in `nginx -t`, a linter, or a policy engine says so.

This is the R1/R2 boundary of the five-regime `proxy_pass` URI specification,
and it is the single most common way a config refactor breaks production
silently.

### D6 — a precedence reorder is not a missing location

```nginx
location /files/ { ... }          →   location ^~ /files/ { ... }
location ~ \.php$ { return 403; }     location ~  \.php$ { return 403; }
```

Nothing was added and nothing was removed. `^~` suppresses regex matching for
that prefix, so `/files/x.php` stops reaching the regex and is served by the
prefix block instead. Reporting that as D1 ("a location went missing") sends the
reader looking for a block that is sitting right there; D6 tells them to look at
the order.

The corollary is that **the modifier alone is not a divergence.** For a request
with no regex competing for it, `location /files/` and `location ^~ /files/`
are byte-for-byte identical handling, and this tool reports nothing. A
verification tool that cries wolf is worse than none.

### D11 — a server block is a routing decision

Changing `server_name`, dropping `ssl` from a `listen`, or narrowing
`ssl_protocols` never appears in a route comparison, because every route still
resolves. It is still the reason the site is down. D11 covers both the
certificate/protocol facet and the case where a *different virtual server*
answered the request.

### D12 — what the engine will not guess

Some directives change behaviour in ways a static simulator cannot evaluate:
`auth_request`, `mirror`, `sub_filter`, any of the `*_by_lua_*` family. When one
of these is present, the report says so under **Not verified**, on both sides,
and does not count that region as evidence of anything.

When one is *removed*, that is D12, and it is Critical. The engine cannot say
how large the change is — which is exactly why it must not quietly score it as
equivalent. "Three locations could not be verified" is a credible report. A
wrong answer is not.

## Two classes the corpus decides, not the request

D7 and D8 are statements about the whole probe set: no single request can show
that a location *never* wins. They are computed after every probe has run, and
they carry the request count with them, because "47 requests used to land here"
is actionable and "something moved" is not.

A location that no probe reached on **either** side is not reported as
unreachable. The evidence for that claim is absent, and its absence is reported
separately as a coverage gap.

## Severity is a policy, not a fact

The severities above are the default. They encode one opinion: a change to where
traffic goes should block a merge, and a change to a buffer size should not. A
team that ships large uploads may disagree about D10, and `--gate` exists so
they can.

What is *not* a policy choice is the classification itself. Which class a given
change lands in is determined by the behaviour tuple, and it is tested per class
in `tests/test_equiv.py` — because a taxonomy whose classes are not separately
tested collapses into one class the first time someone refactors it.
