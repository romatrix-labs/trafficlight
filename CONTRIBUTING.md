# Contributing

Bug reports are the most useful contribution, above all a config where
Trafficlight and nginx disagree. Use the issue form, and remove secrets and
internal hostnames first. Report missed access changes privately, as described
in [SECURITY.md](SECURITY.md).

## Before you send a pull request

**Please open an issue first.** The engine in `src/routesim` is shared with
[routesim](https://github.com/romatrix-labs/routesim), so a change has to land
in more than one place. We may apply your fix ourselves instead of merging the
pull request. If we do, we will credit you.

Small fixes to the documentation need no issue.

## Running the tests

```
git clone https://github.com/romatrix-labs/trafficlight
cd trafficlight
pip install -e ".[dev]"
pytest
```

Python 3.10 or newer. nginx is not needed.

## What a change needs

- A test that fails without it.
- For anything about how nginx behaves, a note of the nginx version you checked
  it on. The documentation alone is not enough.
- No silent gaps. If Trafficlight cannot evaluate something, it has to say so
  under **Not verified**.

## Licence

Contributions are accepted under the project's licence, [Apache-2.0](LICENSE).
