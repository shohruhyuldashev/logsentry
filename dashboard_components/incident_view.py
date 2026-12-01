"""Dynamic incident summary and analysis-package exports."""

from __future__ import annotations

from typing import Mapping, Sequence

import streamlit as st

from dashboard_utils import build_incident_report, summary_to_json_bytes

__all__ = ["render_incident"]


def render_incident(
    result: Mapping[str, object],
    events: Sequence[object],
    meta: Mapping[str, object],
) -> None:
    """Render the generated incident summary and its download options."""
    st.subheader("Incident summary")

    markdown = build_incident_report(result, events, meta)

    with st.expander("View the generated incident summary (Markdown)", expanded=False):
        st.markdown(markdown)

    st.download_button(
        "Download incident summary (Markdown)",
        data=markdown.encode("utf-8"),
        file_name="INCIDENT.md",
        mime="text/markdown",
        help="A dataset-consistent incident summary generated from the current analysis.",
    )

    # Optional analysis package: full result as JSON (no raw logs).
    package = {
        "generator": "LogSentry Week 4 dashboard",
        "meta": {k: v for k, v in meta.items() if k != "thresholds"},
        "thresholds": meta.get("thresholds", {}),
        "summary": result["summary"],
        "alerts": result["alerts"],
    }
    st.download_button(
        "Download analysis summary (JSON)",
        data=summary_to_json_bytes(package),
        file_name="logsentry-analysis.json",
        mime="application/json",
        help="Summary statistics and alerts only — the uploaded raw log is never included.",
    )

    st.caption(
        "The report is generated from the currently analysed data, never from a "
        "different sample file, and never fabricates events, timestamps, IPs or "
        "compromise claims."
    )
