# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""A virtual filesystem, so filesystem-dependent outcomes can be predicted.

The engine used to stop at `try_files` and at static file serving, because the
answer depends on which files exist. Over the harvested corpus that put 1,101
of 2,541 probes -- 43% -- out of reach (FIDELITY.md §3c), and with them the
single most common real-world pattern: the SPA / front-controller fallback,
`try_files $uri $uri/ /index.html`.

The way out is not to guess the filesystem but to *fix* it. The differential
harness gives nginx a private fixture directory in which exactly the
directories declared by `root` exist and nothing else, and hands the engine the
same description. Both sides then look at the same filesystem by construction,
and the outcome nginx produces is evidence about the engine again.

Paths here are nginx's own, as written in the config. A relative `root` is
resolved against nginx's prefix, modelled as the directory ``/__prefix__``;
with no `root` anywhere in scope nginx uses ``html`` under that prefix.

The filesystem is opt-in: an engine run without one behaves exactly as before.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from typing import Iterable, Optional

#: Where a relative `root` resolves. nginx resolves it against its prefix; the
#: harness maps this directory into its fixture tree.
PREFIX_DIR = "/__prefix__"
#: nginx's compiled-in default when no `root` is in scope.
DEFAULT_ROOT = PREFIX_DIR + "/html"


def resolve_root(arg: str) -> str:
    """A `root` argument as an absolute path in this filesystem."""
    if arg.startswith("/"):
        path = arg
    else:
        path = f"{PREFIX_DIR}/{arg}"
    path = posixpath.normpath(path)
    return "/" if path == "//" else path


def join(root: str, uri: str) -> str:
    """nginx's `root` mapping: the root, then the URI, concatenated as text."""
    if not uri.startswith("/"):
        uri = "/" + uri
    return root.rstrip("/") + uri


@dataclass
class VirtualFS:
    """Which paths exist, and whether each is a file or a directory."""

    dirs: set[str] = field(default_factory=set)
    files: set[str] = field(default_factory=set)

    @classmethod
    def from_roots(cls, roots: Iterable[str], files: Iterable[str] = ()) -> "VirtualFS":
        fs = cls()
        for root in roots:
            fs.add_dir(resolve_root(root))
        for path in files:
            fs.add_file(path)
        return fs

    @classmethod
    def for_config(cls, config) -> "VirtualFS":
        """The filesystem the differential harness builds for `config`.

        Every literal `root` directory exists (empty), plus nginx's default root.
        Roots containing variables cannot be created ahead of a request and are
        left out; the engine declares requests under them unmodelled.
        """
        return cls.from_roots([DEFAULT_ROOT, *literal_roots(config)])

    def add_dir(self, path: str) -> None:
        path = _clean(path)
        while True:
            self.dirs.add(path)
            if path == "/":
                return
            path = posixpath.dirname(path) or "/"

    def add_file(self, path: str) -> None:
        path = _clean(path)
        self.files.add(path)
        self.add_dir(posixpath.dirname(path) or "/")

    def is_dir(self, path: str) -> bool:
        return _clean(path) in self.dirs

    def is_file(self, path: str) -> bool:
        # A trailing slash names a directory: "/a.html/" is never a file.
        return not path.endswith("/") and _clean(path) in self.files


def literal_roots(config) -> list[str]:
    """Every `root` argument in `config` that is free of variables."""
    out: list[str] = []

    def take(directives) -> None:
        for d in directives:
            if d.get("directive") == "root" and d.get("args"):
                arg = str(d["args"][0])
                if "$" not in arg:
                    out.append(arg)

    def walk(locations) -> None:
        for loc in locations:
            take(loc.directives)
            walk(loc.children)

    take(config.http_directives)
    for server in config.servers:
        take(server.directives)
        walk(server.locations)
    return out


def _clean(path: str) -> str:
    if not path:
        return "/"
    cleaned = posixpath.normpath(path)
    return "/" if cleaned in ("", ".", "//") else cleaned


def first(directives, name: str) -> Optional[dict]:
    for d in directives:
        if d.get("directive") == name:
            return d
    return None
