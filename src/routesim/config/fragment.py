# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Restore the missing context around an nginx configuration *fragment*.

Most nginx configuration people actually have is not a standalone config. It is
an `include` fragment -- a `conf.d/site.conf`, a snippet meant to be pulled into
an existing `http`, `server` or `location` block. Parsed on its own it is a
grammar error, which means a tool that only accepts complete configs rejects the
majority of real input on the first try.

Wrapping restores the missing context so the directives someone actually wrote
can be evaluated. The cost is a synthetic outer block, and **any result derived
this way has to say so** -- the listen port, the `server_name` and the enclosing
location were invented here, not read from the user's file, and a report that
did not disclose that would be attributing behaviour to a configuration that
does not exist.
"""

from __future__ import annotations

import os
import tempfile

#: Shallowest first: a file that parses unwrapped must never be wrapped, or the
#: synthetic `server_name` would silently override a real one.
_WRAPPERS = (
    ("none", "{body}"),
    ("http", "http {{\n{body}\n}}"),
    ("server", "http {{\n  server {{\n    listen 80 default_server;\n"
               "    server_name fragment.test;\n{body}\n  }}\n}}"),
    ("location", "http {{\n  server {{\n    listen 80 default_server;\n"
                 "    server_name fragment.test;\n    location / {{\n{body}\n"
                 "    }}\n  }}\n}}"),
)

#: What each context invented, for the disclosure line in a report.
SYNTHETIC = {
    "none": "",
    "http": "an enclosing `http` block",
    "server": "an enclosing `http` and `server` block (listen 80, "
              "server_name fragment.test)",
    "location": "an enclosing `http`, `server` and `location /` block "
                "(listen 80, server_name fragment.test)",
}


def wrap_fragment(text: str) -> tuple:
    """Return (wrapped_text, context) for the shallowest context that parses.

    `context` is "none" when the file was already a complete config. Returns
    (None, None) when no wrapping makes it parse -- typically a fragment using
    directives outside the simulated subset.
    """
    from . import ConfigError, load_string

    for name, template in _WRAPPERS:
        candidate = template.format(body=text)
        try:
            config = load_string(candidate)
        except (ConfigError, Exception):    # noqa: BLE001 - any parse failure
            continue
        if config.servers:
            return candidate, name
    return None, None


def load_possible_fragment(path: str, allow_missing_includes: bool = False) -> tuple:
    """Load `path`, wrapping it if it is a fragment.

    Returns (Config, context). `context` is "none" for a complete config and
    names the synthesised scope otherwise. Raises ConfigError when nothing
    parses, carrying the *unwrapped* error, because that is the one that names
    the line the user has to look at -- except when the only problem is an
    include that is not here, which is reported as exactly that.
    """
    from . import ConfigError, MissingIncludeError, load_file

    try:
        return load_file(path, allow_missing_includes), "none"
    except MissingIncludeError:
        raise
    except ConfigError as unwrapped:
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        with tempfile.TemporaryDirectory(prefix="trafficlight-") as stage:
            _stage_includes(path, stage)
            wrapped = os.path.join(stage, _WRAPPED_NAME)
            for name, template in _WRAPPERS[1:]:
                with open(wrapped, "w", encoding="utf-8") as handle:
                    handle.write(template.format(body=text))
                try:
                    config = load_file(wrapped, allow_missing_includes)
                except MissingIncludeError as exc:
                    raise MissingIncludeError(
                        [_unstage(n, stage) for n in exc.names]) from None
                except Exception:       # noqa: BLE001 - try the next context
                    continue
                if config.servers:
                    config.missing_includes = [
                        _unstage(n, stage) for n in config.missing_includes]
                    return config, name
        raise unwrapped


_WRAPPED_NAME = "__trafficlight_wrapped__.conf"


def _stage_includes(path: str, stage: str) -> None:
    """Make relative includes of a fragment resolvable from `stage`.

    nginx resolves them against the directory of nginx.conf, not of the
    fragment: `conf.d/site.conf` saying `include fastcgi_params;` means the
    file one level up. So the parent directory wins when it holds nginx.conf,
    and the fragment's own directory does otherwise. Links are used so nothing
    is written next to the user's files.
    """
    own = os.path.dirname(os.path.abspath(path))
    parent = os.path.dirname(own)
    order = [own, parent]
    if os.path.isfile(os.path.join(parent, "nginx.conf")):
        order.reverse()
    for directory in order:
        try:
            entries = os.listdir(directory)
        except OSError:
            continue
        for entry in entries:
            link = os.path.join(stage, entry)
            if os.path.lexists(link):
                continue
            try:
                os.symlink(os.path.join(directory, entry), link)
            except OSError:
                # No symlinks here (Windows without the privilege): includes
                # stay unresolved and are reported as missing by name.
                return


def _unstage(name: str, stage: str) -> str:
    return os.path.relpath(name, stage) if name.startswith(stage + os.sep) else name
