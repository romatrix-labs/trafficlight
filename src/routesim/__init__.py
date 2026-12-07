# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""routesim -- a high-fidelity nginx routing simulator.

Predict how a request flows through an nginx config (which server block, which
location, the full rewrite/return chain, and the final upstream + URI) without
deploying anything.
"""

from .config import Config, ConfigError, load_file, load_string
from .engine import Request, Trace, evaluate, parse_request

__version__ = "0.0.1"

__all__ = [
    "Config",
    "ConfigError",
    "Request",
    "Trace",
    "evaluate",
    "load_file",
    "load_string",
    "parse_request",
    "__version__",
]
