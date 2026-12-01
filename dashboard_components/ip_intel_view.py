"""Flagged source-IP intelligence table with accurate classification."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard_utils import CLASSIFICATION_ORDER, IP_FAMILIES, classify_ip, risk_level

__all__ = ["build_ip_frame", "render_ip_intel"]


def build_ip_frame(failed_ips: list, alerts_df: pd.DataFrame) -> pd.DataFrame:
    """Attach network classification and a transparent risk indicator to each IP."""
    if not failed_ips:
        return pd.DataFrame(
            columns=["ip", "failed", "targeted_users", "first_seen", "last_seen",
                     "classification", "class_key", "risk"]
        )
    alert_ips = set(alerts_df["ip"]) if not alerts_df.empty else set()
    frame = pd.DataFrame(failed_ips)
    classes = frame["ip"].map(lambda ip: classify_ip(ip))
    frame["classification"] = classes.map(lambda c: c["label"])
    frame["class_key"] = classes.map(lambda c: c["key"])
    frame["risk"] = [
        risk_level(int(row.failed), int(row.targeted_users), row.ip in alert_ips)
        for row in frame.itertuples(index=False)
    ]
    frame["failed"] = frame["failed"].astype(int)
    frame["targeted_users"] = frame["targeted_users"].astype(int)
    return frame.sort_values(
        by=["failed", "targeted_users", "ip"], ascending=[False, False, True]
    ).reset_index(drop=True)


def render_ip_intel(failed_ips: list, alerts_df: pd.DataFrame) -> None:
    """Render the flagged source-IP table, filters and per-IP inspector."""
    st.subheader("Flagged source IP intelligence")

    if not failed_ips:
        st.info("No failed source IP addresses were recorded in the accepted events.")
        return

    frame = build_ip_frame(failed_ips, alerts_df)

    filter_col, search_col, _ = st.columns([1.2, 1, 1])
    with filter_col:
        present = [k for k in CLASSIFICATION_ORDER if k in set(frame["class_key"])]
        selected = st.multiselect(
            "Network classification",
            options=present,
            default=present,
            format_func=lambda k: IP_FAMILIES[k],
            help="Filter the table by IP class. A private IP is not automatically malicious.",
        )
    with search_col:
        query = st.text_input(
            "Search IP address", value="", help="Case-insensitive substring match."
        )

    visible = frame[frame["class_key"].isin(selected)] if selected else frame
    if query:
        visible = visible[visible["ip"].str.contains(query, case=False, na=False)]

    st.caption(
        f"{len(visible):,} of {len(frame):,} unique source IP(s) shown. "
        "Sorted by failed attempts. Classification describes the address type only — "
        "it is not threat intelligence."
    )

    display = visible[
        ["ip", "failed", "targeted_users", "classification", "risk", "first_seen", "last_seen"]
    ].rename(
        columns={
            "ip": "IP Address",
            "failed": "Failed Attempts",
            "targeted_users": "Targeted Accounts",
            "classification": "Network Classification",
            "risk": "Risk Indicator",
            "first_seen": "First Seen",
            "last_seen": "Last Seen",
        }
    )
    st.dataframe(
        display,
        width="stretch",
        height=320,
        hide_index=True,
        column_config={
            "Failed Attempts": st.column_config.ProgressColumn(
                "Failed Attempts", min_value=0, max_value=int(display["Failed Attempts"].max() or 1)
            ),
        },
    )

    st.markdown("**Inspect a specific source IP**")
    ip_choices = list(frame["ip"])
    selected_ip = st.selectbox(
        "Select an IP to view its related alerts",
        options=ip_choices,
        index=None,
        placeholder="Choose a source IP…",
        format_func=lambda ip: f"{ip}  ·  {classify_ip(ip)['label']}  ·  {int(frame.loc[frame['ip'] == ip, 'failed'].iloc[0])} failures",
    )
    if selected_ip:
        related = alerts_df[alerts_df["ip"] == selected_ip]
        if related.empty:
            st.info(f"No detection alerts reference `{selected_ip}`. It may still appear "
                    "in the failure statistics without crossing a detection threshold.")
        else:
            st.caption(f"{len(related)} alert(s) reference `{selected_ip}`:")
            st.dataframe(
                related[["time", "rule", "severity", "user", "count", "detail"]]
                .rename(columns={"time": "Time", "rule": "Rule", "severity": "Severity",
                                 "user": "Account", "count": "Signals", "detail": "Detail"}),
                width="stretch",
                hide_index=True,
            )
