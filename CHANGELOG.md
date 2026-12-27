# Changelog

## Unreleased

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
