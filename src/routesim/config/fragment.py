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

from typing import Optional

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


def load_possible_fragment(path: str) -> tuple:
    """Load `path`, wrapping it if it is a fragment.

    Returns (Config, context). `context` is "none" for a complete config and
    names the synthesised scope otherwise. Raises ConfigError when nothing
    parses, carrying the *unwrapped* error, because that is the one that names
    the line the user has to look at.
    """
    from . import ConfigError, load_file, load_string

    try:
        return load_file(path), "none"
    except ConfigError as unwrapped:
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        wrapped, context = wrap_fragment(text)
        if wrapped is None or context == "none":
            raise unwrapped
        return load_string(wrapped), context
