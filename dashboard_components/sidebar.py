"""Sidebar: analysis configuration controls."""

from __future__ import annotations

from typing import Dict

import streamlit as st

from logsentry import Thresholds

__all__ = ["DEFAULTS", "render_sidebar"]

DEFAULTS: Dict[str, object] = {
    "cfg_format": "auto",
    "cfg_year": 2026,
    "cfg_window": 15,
    "cfg_brute": 5,
    "cfg_spray": 6,
    "cfg_distributed": 6,
    "cfg_enumeration": 5,
    "cfg_compromise": 3,
}

LOG_FORMATS = ("auto", "syslog", "project", "rfc3339")


def _reset_defaults() -> None:
    for key, value in DEFAULTS.items():
        st.session_state[key] = value


def render_sidebar() -> Dict[str, object]:
    """Render the configuration sidebar and return the chosen settings."""
    # Seed defaults once so the `key=`-based widgets below do not fall back to
    # their own min/default values on first run.
    for key, value in DEFAULTS.items():
        if key not in st.session_state:
            st.session_state[key] = value

    with st.sidebar:
        st.header("Analysis configuration")
        st.caption(
            "Changing any setting re-runs the analysis immediately. The defaults "
            "are tuned so the bundled samples demonstrate every detection rule; "
            "the engine's own defaults are a 15-minute window and a brute-force "
            "threshold of 8."
        )

        st.button("Reset to defaults", on_click=_reset_defaults)

        log_format = st.selectbox(
            "Log format",
            LOG_FORMATS,
            key="cfg_format",
            help="auto detects project / syslog / RFC3339 per line; the others force one parser.",
        )
        year = st.number_input(
            "Syslog year",
            min_value=2000,
            max_value=2100,
            step=1,
            key="cfg_year",
            help="Syslog timestamps omit the year. Only used for syslog-format lines.",
        )
        window = st.slider(
            "Detection window (minutes)",
            min_value=1,
            max_value=60,
            step=1,
            key="cfg_window",
            help="Sliding window shared by every detector.",
        )

        st.markdown("**Detection thresholds**")
        brute = st.number_input(
            "Brute force — failures per IP+account",
            min_value=1,
            max_value=100,
            key="cfg_brute",
        )
        spray = st.number_input(
            "Password spray — accounts per IP",
            min_value=1,
            max_value=100,
            key="cfg_spray",
        )
        distributed = st.number_input(
            "Distributed attack — IPs per account",
            min_value=1,
            max_value=100,
            key="cfg_distributed",
        )
        enumeration = st.number_input(
            "Username enumeration — invalid users per IP",
            min_value=1,
            max_value=100,
            key="cfg_enumeration",
        )
        compromise = st.number_input(
            "Success after failures",
            min_value=1,
            max_value=100,
            key="cfg_compromise",
        )

        thresholds = Thresholds(
            window_minutes=int(window),
            brute_force=int(brute),
            spray=int(spray),
            distributed=int(distributed),
            enumeration=int(enumeration),
            compromise=int(compromise),
        )

        st.divider()
        st.caption(
            "Detection is evidence-based: a private or documentation IP is not "
            "automatically malicious, and a high failure count indicates "
            "suspicious activity rather than proof of an attacker."
        )

    return {
        "log_format": log_format,
        "year": int(year),
        "thresholds": thresholds,
    }
