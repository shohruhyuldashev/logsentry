"""Bundled synthetic training samples for one-click demo loading."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Tuple

import streamlit as st

__all__ = ["SAMPLE_FILES", "load_sample_bytes", "render_sample_picker"]

_ROOT = Path(__file__).resolve().parent.parent

# filename -> (label, description, recommended log format)
SAMPLE_FILES: Dict[str, Tuple[str, str, str]] = {
    "sample_syslog_auth.log": (
        "sample_syslog_auth.log — 5 detection scenarios (recommended)",
        "A compact syslog sample that exercises all five detection rules.",
        "syslog",
    ),
    "sample_auth.log": (
        "sample_auth.log — 1,000 line randomized log",
        "A larger project-format sample for stress and performance checks.",
        "auto",
    ),
}


def load_sample_bytes(filename: str) -> bytes:
    """Read a bundled sample's bytes from disk."""
    return (_ROOT / filename).read_bytes()


def render_sample_picker() -> str:
    """Render the training-sample selector and return the chosen filename."""
    options = list(SAMPLE_FILES)
    labels = {name: SAMPLE_FILES[name][0] for name in options}
    return st.radio(
        "Or load a bundled synthetic training sample",
        options=options,
        format_func=lambda name: labels[name],
        index=None,
        help="Clearly-labelled synthetic data for demo and evaluation.",
    )
