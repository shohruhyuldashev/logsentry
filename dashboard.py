#!/usr/bin/env python3
"""LogSentry — SSH authentication monitoring dashboard (SkillMe Week 4).

Run with ``streamlit run dashboard.py``.

The dashboard uses the existing :mod:`logsentry` engine as its single source of
truth: one :class:`Analyzer` pass produces the KPIs, the timeline, the alert
table and the incident summary, so every number on screen agrees.
"""

from __future__ import annotations

from datetime import datetime

import streamlit as st

from logsentry import Thresholds

from dashboard_components import (
    alert_explorer_view,
    detection_view,
    header,
    incident_view,
    insights,
    ip_intel_view,
    kpis,
    samples as samples_mod,
    sidebar as sidebar_mod,
    timeline_view,
    user_analytics_view,
)
from dashboard_components.theme import apply_theme
from dashboard_utils.validation import UploadError, decode_upload, split_log_lines

st.set_page_config(
    page_title="LogSentry | Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_theme()
header.render_brand()

config = sidebar_mod.render_sidebar()

# --------------------------------------------------------------------------- #
# Data loading
# --------------------------------------------------------------------------- #
upload_col, sample_col = st.columns([1.4, 1])
with upload_col:
    uploaded = st.file_uploader(
        "Upload SSH authentication log (.log, .txt, .gz)",
        type=["log", "txt", "gz"],
        help="Files are processed in memory and never written to disk. Up to 10 MiB.",
    )
with sample_col:
    sample_name = samples_mod.render_sample_picker()

filename: str | None = None
raw: bytes | None = None
if uploaded is not None:
    filename = uploaded.name
    raw = uploaded.getvalue()
elif sample_name:
    filename = sample_name
    raw = samples_mod.load_sample_bytes(sample_name)

if raw is None:
    header.render_ethical_notice()
    st.info(
        "Upload an SSH authentication log, or select a bundled synthetic training "
        "sample from the list above to explore the dashboard immediately."
    )
    st.code(
        "python -m pip install -r requirements.txt\nstreamlit run dashboard.py",
        language="bash",
    )
    st.stop()

# --------------------------------------------------------------------------- #
# Decode + validate
# --------------------------------------------------------------------------- #
try:
    text = decode_upload(filename, raw)
except UploadError as exc:
    header.render_status(filename, "Rejected", "#ef4444", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    st.error(str(exc))
    header.render_ethical_notice()
    st.stop()

lines, has_entries = split_log_lines(text)
if not has_entries:
    header.render_status(filename, "Empty", "#f59e0b", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    st.warning("The uploaded file is empty or contains no log entries.")
    header.render_ethical_notice()
    st.stop()


# --------------------------------------------------------------------------- #
# Analysis (cached by content + configuration)
# --------------------------------------------------------------------------- #
@st.cache_data(show_spinner="Analysing authentication log…")
def analyze_text(
    _filename: str,
    text: str,
    log_format: str,
    year: int,
    window: int,
    brute: int,
    spray: int,
    distributed: int,
    enumeration: int,
    compromise: int,
) -> dict:
    from dashboard_utils.data_processing import alerts_frame, analyze_lines

    thresholds = Thresholds(
        window_minutes=window,
        brute_force=brute,
        spray=spray,
        distributed=distributed,
        enumeration=enumeration,
        compromise=compromise,
    )
    analyzer, events = analyze_lines(text.splitlines(), thresholds, log_format, year)
    result = analyzer.result()
    return {
        "result": result,
        "events": events,
        "alerts_df": alerts_frame(analyzer.alerts),
    }


thresholds: Thresholds = config["thresholds"]
data = analyze_text(
    filename,
    text,
    config["log_format"],
    config["year"],
    thresholds.window_minutes,
    thresholds.brute_force,
    thresholds.spray,
    thresholds.distributed,
    thresholds.enumeration,
    thresholds.compromise,
)

result = data["result"]
events = data["events"]
alerts_df = data["alerts_df"]
summary = result["summary"]

analyzed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
if summary["parsed_entries"] == 0:
    status, color = "No events parsed", "#f59e0b"
elif result["alerts"]:
    status, color = f"{len(result['alerts']):,} alert(s)", "#ef4444"
else:
    status, color = "No alerts", "#34d399"

header.render_status(filename, status, color, analyzed_at)
header.render_ethical_notice()

if summary["parsed_entries"] == 0:
    st.warning(
        f"No SSH login events were parsed from `{filename}` "
        f"({summary['skipped_lines']:,} line(s) skipped). Try a different log format "
        "in the sidebar (syslog / rfc3339 / project)."
    )

# --------------------------------------------------------------------------- #
# Sections
# --------------------------------------------------------------------------- #
kpis.render_kpis(result, events)

tabs = st.tabs(["Activity", "Detection", "IP Intelligence", "Users", "Alerts", "Incident"])

with tabs[0]:
    timeline_view.render_timeline(events)

with tabs[1]:
    detection_view.render_detection(alerts_df)
    st.divider()
    insights.render_insights(result, alerts_df)

with tabs[2]:
    ip_intel_view.render_ip_intel(result["failed_ips"], alerts_df)

with tabs[3]:
    user_analytics_view.render_user_analytics(result["users"], alerts_df)

with tabs[4]:
    alert_explorer_view.render_alert_explorer(alerts_df)

with tabs[5]:
    meta = {
        "filename": filename,
        "log_format": config["log_format"],
        "year": config["year"] if config["log_format"] in ("syslog", "auto") else None,
        "analyzed_at": analyzed_at,
        "thresholds": {
            "window_minutes": thresholds.window_minutes,
            "brute_force": thresholds.brute_force,
            "spray": thresholds.spray,
            "distributed": thresholds.distributed,
            "enumeration": thresholds.enumeration,
            "compromise": thresholds.compromise,
        },
    }
    incident_view.render_incident(result, events, meta)

st.divider()
header.render_ethical_notice()
