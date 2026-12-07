# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Romatrix Labs
"""Behavioural equivalence between two configurations.

    behaviour(config, request) -> tuple

Two configs are behaviourally equivalent *over a corpus* iff that tuple is
identical for every request in it. Everything here is packaging around that one
deterministic primitive: the corpus that makes the statement meaningful, the
taxonomy that makes a divergence actionable, and the report that makes it
attachable to a change record.
"""

from .behaviour import (Behaviour, behaviour, from_trace,
                        unmodelled_directives)
from .classify import TAXONOMY, Divergence, Finding
from .corpus import Coverage, Probe, build_corpus, edge_labels, match_edges
from .output import render_json, render_text
from .run import Comparison, GATE_LEVELS, Unsimulable, compare_configs

__all__ = [
    "Behaviour", "behaviour", "from_trace", "unmodelled_directives",
    "TAXONOMY", "Divergence", "Finding",
    "Coverage", "Probe", "build_corpus", "edge_labels", "match_edges",
    "Comparison", "GATE_LEVELS", "Unsimulable", "compare_configs",
    "render_text", "render_json",
]
