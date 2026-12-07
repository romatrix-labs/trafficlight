# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Shared helpers for the semantics suite."""

from __future__ import annotations

import pytest

from routesim import evaluate, load_string, parse_request
from routesim.engine import Trace


def route(conf: str, request_spec: str) -> Trace:
    """Parse `conf`, fire `request_spec`, return the resulting Trace."""
    config = load_string(conf)
    request = parse_request(request_spec)
    return evaluate(config, request)


@pytest.fixture
def route_fn():
    return route
