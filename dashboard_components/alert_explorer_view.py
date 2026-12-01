"""Security alerts explorer: filters, sorting, drill-down and safe exports."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard_utils import (
    alerts_frame_to_csv_bytes,
    alerts_frame_to_json_bytes,
    spreadsheet_safe_frame,
)

__all__ = ["render_alert_explorer"]

_DISPLAY_COLUMNS = {
    "time": "Time",
    "rule": "Detection Rule",
    "severity": "Severity",
    "ip": "Source IP",
    "user": "Username",
    "count": "Signals",
    "window_minutes": "Window (min)",
    "detail": "Explanation",
}


def render_alert_explorer(alerts_df: pd.DataFrame) -> None:
    """Render the full alert table with filters, drill-down and CSV/JSON export."""
    st.subheader("Security alerts explorer")

    if alerts_df.empty:
        st.success("No detection rules were triggered by the selected thresholds.")
        return

    st.caption(
        f"{len(alerts_df):,} alert(s). The count here equals the KPI card because both "
        "read the same analysis result; filters only change the visible subset."
    )

    # Filters
    f1, f2, f3, f4 = st.columns([1, 1, 1, 1])
    with f1:
        severities = sorted(alerts_df["severity"].dropna().unique().tolist())
        sel_severity = st.multiselect("Severity", severities, default=severities)
    with f2:
        rules = sorted(alerts_df["rule"].dropna().unique().tolist())
        sel_rule = st.multiselect("Detection rule", rules, default=rules)
    with f3:
        ip_query = st.text_input("Search IP", value="", help="Substring match.")
    with f4:
        user_query = st.text_input("Search username", value="", help="Substring match.")

    newest_first = st.toggle("Newest first", value=False, help="Order by timestamp.")

    visible = alerts_df
    if sel_severity:
        visible = visible[visible["severity"].isin(sel_severity)]
    if sel_rule:
        visible = visible[visible["rule"].isin(sel_rule)]
    if ip_query:
        visible = visible[visible["ip"].str.contains(ip_query, case=False, na=False)]
    if user_query:
        visible = visible[visible["user"].str.contains(user_query, case=False, na=False)]
    visible = visible.sort_values("ts", ascending=not newest_first).reset_index(drop=True)

    display = visible.rename(columns=_DISPLAY_COLUMNS)[list(_DISPLAY_COLUMNS.values())]

    event = st.dataframe(
        display,
        width="stretch",
        height=380,
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
    )

    # Drill-down: inspect the selected alert row.
    selected_rows = getattr(getattr(event, "selection", None), "rows", None) or []
    if selected_rows:
        idx = selected_rows[0]
        row = visible.iloc[idx]
        with st.expander("Selected alert — full details", expanded=True):
            st.markdown(
                f"**{row['rule']}** · {row['severity']}\n\n"
                f"- **Time:** `{row['time']}`\n"
                f"- **Source IP:** `{row['ip']}`\n"
                f"- **Username:** `{row['user']}`\n"
                f"- **Signals:** {row['count']}\n"
                f"- **Detection window:** {row['window_minutes']} minute(s)\n"
                f"- **Explanation:** {row['detail']}"
            )

    st.caption(
        f"Showing {len(visible):,} of {len(alerts_df):,} alert(s) after filtering."
    )

    csv_bytes = alerts_frame_to_csv_bytes(
        visible[["time", "ip", "user", "count", "rule", "severity", "window_minutes", "detail"]]
    )
    json_bytes = alerts_frame_to_json_bytes(
        visible[["time", "ip", "user", "count", "rule", "severity", "window_minutes", "detail"]]
    )
    dl1, dl2, dl3 = st.columns(3)
    with dl1:
        st.download_button(
            "Download filtered alerts (CSV)",
            data=csv_bytes,
            file_name="logsentry-alerts.csv",
            mime="text/csv",
            help="CSV cells are protected against spreadsheet formula injection.",
        )
    with dl2:
        st.download_button(
            "Download filtered alerts (JSON)",
            data=json_bytes,
            file_name="logsentry-alerts.json",
            mime="application/json",
            help="JSON values are exported unchanged (not spreadsheet-safe by design).",
        )
    with dl3:
        full_csv = alerts_frame_to_csv_bytes(
            alerts_df[["time", "ip", "user", "count", "rule", "severity", "window_minutes", "detail"]]
        )
        st.download_button(
            "Download all alerts (CSV)",
            data=full_csv,
            file_name="logsentry-alerts-all.csv",
            mime="text/csv",
            help="Exports the complete alert set, ignoring the current filters.",
        )
