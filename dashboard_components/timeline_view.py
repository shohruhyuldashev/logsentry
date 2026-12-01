"""Authentication-activity timeline (failed vs successful over time)."""

from __future__ import annotations

from typing import Sequence

import altair as alt
import pandas as pd
import streamlit as st

from dashboard_utils.timeline import GRANULARITIES, aggregate_timeline

from .theme import PALETTE, style_chart

__all__ = ["render_timeline"]

_GRANULARITY_LABELS = {
    "auto": "Automatic",
    "minute": "1 minute",
    "5min": "5 minutes",
    "15min": "15 minutes",
    "hour": "1 hour",
}


def _axis_format(frame: pd.DataFrame) -> str:
    if frame.empty:
        return "%H:%M"
    span = frame["time"].max() - frame["time"].min()
    return "%m-%d %H:%M" if span > pd.Timedelta(days=1) else "%H:%M"


def render_timeline(events: Sequence[object]) -> None:
    """Render the failed/successful login timeline with selectable aggregation."""
    st.subheader("Authentication activity timeline")

    if not events:
        st.info("No authentication events with valid timestamps were found.")
        return

    left, right = st.columns([1, 1])
    with left:
        granularity = st.selectbox(
            "Time aggregation",
            list(_GRANULARITY_LABELS),
            index=0,
            format_func=lambda g: _GRANULARITY_LABELS[g],
            help="Group events by time bucket so large logs stay readable.",
        )
    with right:
        show_success = st.checkbox(
            "Show successful logins", value=True, help="Overlay successful logins in green."
        )

    frame = aggregate_timeline(events, granularity=granularity)
    if frame.empty:
        st.info("No failed-login events with valid timestamps were found.")
        return

    value_vars = ["failed", "successful"] if show_success else ["failed"]
    long = frame.melt(
        id_vars=["time"], value_vars=value_vars, var_name="kind", value_name="count"
    )

    color_range = [PALETTE["failed"]]
    if show_success:
        color_range.append(PALETTE["success"])
    scale = alt.Scale(domain=value_vars, range=color_range)

    chart = (
        alt.Chart(long)
        .mark_bar(opacity=0.85)
        .encode(
            x=alt.X(
                "time:T",
                title=None,
                axis=alt.Axis(format=_axis_format(frame), labelAngle=0),
            ),
            y=alt.Y("count:Q", title="Events per bucket"),
            color=alt.Color(
                "kind:N",
                scale=scale,
                legend=alt.Legend(title=None, orient="top"),
            ),
            tooltip=[
                alt.Tooltip("time:T", title="Time", format="%Y-%m-%d %H:%M"),
                alt.Tooltip("kind:N", title="Type"),
                alt.Tooltip("count:Q", title="Events"),
            ],
        )
    )
    st.altair_chart(style_chart(chart))

    peak = frame.loc[frame["failed"].idxmax()]
    st.caption(
        f"Peak failed-login activity: {int(peak['failed']):,} failures at "
        f"{peak['time']:%Y-%m-%d %H:%M}. Grouping: {_GRANULARITY_LABELS[granularity].lower()} buckets."
    )
