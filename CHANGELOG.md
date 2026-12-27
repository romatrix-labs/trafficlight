# Changelog

## 0.2.5

`trafficlight audit --ingress` only; `diff` is unchanged.

**A check that passed before can now fail**, because annotations in Helm values
files are read for the first time.

### Fixed

- Annotations in Helm values files, Argo CD `helm.values` and other YAML outside
  Ingress objects are audited. 0.2.4 answered "No Ingress objects found" and
  passed. `*.yaml.gotmpl` files are read too, or listed as skipped.
- A file that names ingress-nginx annotations in a form the audit cannot read,
  such as a JSON patch or a `--set` value, is listed and the result is marked
  incomplete.
- `rewrite-target: https://new.example/$1` is a 302 redirect, not a path rewrite.
  It is medium when the rest of the path is kept, or when it goes to one fixed
  URL, and high when it uses other capture groups. 0.2.4 called every one with a
  capture group critical and said the app would get the wrong path.

### Added

- JSON output has `values_blocks` and `unread`, and each finding has a `source`
  (`ingress` or `values`).

## 0.2.4

### Fixed

- `error_page`: a target that fails with an error of its own is answered with
  that error, whatever code `error_page` sets. A second error gets a page only
  with `recursive_error_pages on`, and a loop ends in a 500. `return 404 "text"`
  is an ordinary response and gets no error page.
- An edit in a location that every request is rewritten out of, such as a
  `limit_except`, is now listed under **Not verified**. 0.2.3 said nothing.

## 0.2.3

**Upgrade if you use `trafficlight diff` as a check.** Earlier versions could
report "no divergences" for changes that do alter traffic.

### Changes that earlier versions missed

- Paths named only in an `if`, a `map` or a server-level `rewrite` were never
  requested. Adding `rewrite ^/old/(.*) /new/$1 permanent;` passed.
- Access rules built on `geo`, or on any variable the tool does not know, were
  evaluated as if the variable were empty, without saying so.
- An `upstream` moved to other servers under the same name, `http://` changed to
  `https://`, a changed `root`, `alias` or `index`, and a changed `try_files`
  or its fallback.
- `deny`, `auth_basic` and `auth_request` at `http` level, and access rules in
  nested locations.
- One `add_header` or `proxy_set_header` in a location discards every inherited
  one. The report showed the new header and not the lost ones.

Every other edited directive that is not evaluated is now listed under **Not
verified**. Only logging directives are ignored.

### Added

- `--strict`: also exit 1 when an edit could not be verified.
- `--allow-missing-includes`: compare although an included file is not there.
- GitHub Action: `strict` and `allow-missing-includes` inputs, and an
  `unverified` output.

### Fixed

- Fragments with relative includes no longer fail. Missing stock files such as
  `mime.types` and `fastcgi_params` are named and skipped.
- Splitting a location to change only its caching or upload limit is Low
  instead of Critical.
- The GitHub Action resolves relative includes in the base commit.

A check that passed on 0.2.2 may fail on 0.2.3, because these changes are now
reported.
