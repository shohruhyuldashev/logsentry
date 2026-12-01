"""User-level authentication analytics."""

from __future__ import annotations

import pandas as pd
import streamlit as st

__all__ = ["render_user_analytics"]

# Usernames commonly mapped to privileged local accounts.  This is a name-only
# heuristic for triage: it does not know the environment's real access model.
_PRIVILEGED_NAMES = {"root", "admin", "administrator", "sudo", "toor"}


def render_user_analytics(users: list, alerts_df: pd.DataFrame) -> None:
    """Render the per-user activity table with search, sort and drill-down."""
    st.subheader("User authentication analytics")

    if not users:
        st.info("No user activity was recorded in the accepted events.")
        return

    frame = pd.DataFrame(users)
    frame["privileged"] = frame["user"].str.lower().isin(_PRIVILEGED_NAMES)

    search_col, sort_col, _ = st.columns([1.2, 1, 1])
    with search_col:
        query = st.text_input("Search username", value="", key="user_search")
    with sort_col:
        sort_by = st.selectbox(
            "Sort by",
            ["failed", "total", "success_rate", "unique_ips"],
            format_func=lambda s: {
                "failed": "Failed attempts",
                "total": "Total attempts",
                "success_rate": "Success rate",
                "unique_ips": "Unique source IPs",
            }[s],
        )

    visible = frame
    if query:
        visible = visible[visible["user"].str.contains(query, case=False, na=False)]

    st.caption(
        f"{len(visible):,} of {len(frame):,} account(s). Accounts named `root`/`admin` "
        "are flagged by name only — this does not know the real privilege model."
    )

    display = visible[
        ["user", "privileged", "total", "successful", "failed", "success_rate",
         "unique_ips", "first_seen", "last_seen"]
    ].sort_values(by=[sort_by, "failed"], ascending=False).rename(
        columns={
            "user": "Username",
            "privileged": "Privileged (name)",
            "total": "Total Attempts",
            "successful": "Successful",
            "failed": "Failed",
            "success_rate": "Success Rate %",
            "unique_ips": "Unique IPs",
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
            "Privileged (name)": st.column_config.CheckboxColumn("Privileged (name)"),
            "Success Rate %": st.column_config.ProgressColumn(
                "Success Rate %", min_value=0.0, max_value=100.0, format="%.1f%%"
            ),
        },
    )

    st.markdown("**Inspect a specific account**")
    user_choices = list(frame["user"])
    selected_user = st.selectbox(
        "Select an account to view its related alerts",
        options=user_choices,
        index=None,
        placeholder="Choose an account…",
        format_func=lambda u: (
            f"{u}  ·  {int(frame.loc[frame['user'] == u, 'failed'].iloc[0])} failed / "
            f"{int(frame.loc[frame['user'] == u, 'successful'].iloc[0])} successful"
        ),
    )
    if selected_user:
        related = alerts_df[alerts_df["user"] == selected_user]
        if related.empty:
            st.info(f"No detection alerts reference account `{selected_user}`.")
        else:
            st.caption(f"{len(related)} alert(s) reference account `{selected_user}`:")
            st.dataframe(
                related[["time", "rule", "severity", "ip", "count", "detail"]]
                .rename(columns={"time": "Time", "rule": "Rule", "severity": "Severity",
                                 "ip": "Source IP", "count": "Signals", "detail": "Detail"}),
                width="stretch",
                hide_index=True,
            )
