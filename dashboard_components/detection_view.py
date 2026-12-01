"""Attack detection analytics: rule overview and alert distribution charts."""

from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from logsentry import RULES

from dashboard_utils.timeline import aggregate_values

from .theme import SEVERITY_COLORS, PALETTE, severity_color, style_chart

__all__ = ["render_detection"]

_RULE_ORDER = [
    "BRUTE_FORCE",
    "PASSWORD_SPRAY",
    "DISTRIBUTED_ATTACK",
    "USERNAME_ENUMERATION",
    "SUCCESS_AFTER_FAILURES",
]


def _rule_top(rule: str, frame: pd.DataFrame) -> str:
    """A short, evidence-based 'top source/account' hint for a rule."""
    subset = frame[frame["rule"] == rule]
    if subset.empty:
        return "—"
    if rule in ("BRUTE_FORCE", "SUCCESS_AFTER_FAILURES"):
        pairs = subset.groupby(["ip", "user"]).size().idxmax()
        return f"{pairs[1]} ← {pairs[0]}"
    if rule in ("PASSWORD_SPRAY", "USERNAME_ENUMERATION"):
        return f"IP {subset['ip'].value_counts().idxmax()}"
    if rule == "DISTRIBUTED_ATTACK":
        return f"account {subset['user'].value_counts().idxmax()}"
    return "—"


def _rule_card(rule: str, severity: str, count: int, top: str) -> str:
    color = severity_color(severity)
    return (
        '<div class="ls-kpi" style="border-left-color:' + color + ';">'
        '<div style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;">'
        f'<span style="font-weight:700;color:#e2e8f0;">{rule.replace("_", " ").title()}</span>'
        f'<span style="color:{color};font-size:0.68rem;font-weight:700;border:1px solid {color};'
        f'border-radius:999px;padding:0.05rem 0.5rem;white-space:nowrap;">{severity}</span>'
        "</div>"
        f'<div style="color:#8b98b5;font-size:0.72rem;margin-top:0.35rem;min-height:2.2em;">{RULES[rule][1]}</div>'
        f'<div style="font-size:1.3rem;font-weight:700;color:#e2e8f0;margin-top:0.3rem;">{count}</div>'
        f'<div style="color:#8b98b5;font-size:0.7rem;">{top}</div>'
        "</div>"
    )


def render_detection(alerts_df: pd.DataFrame) -> None:
    """Render the detection overview, rule cards and alert charts."""
    st.subheader("Attack detection analytics")

    cards = [
        _rule_card(
            rule,
            RULES[rule][0],
            int((alerts_df["rule"] == rule).sum()) if not alerts_df.empty else 0,
            _rule_top(rule, alerts_df),
        )
        for rule in _RULE_ORDER
    ]
    st.markdown('<div class="ls-kpi-row">' + "".join(cards) + "</div>", unsafe_allow_html=True)

    if alerts_df.empty:
        st.success(
            "No detection thresholds were exceeded. This is **not** proof that the "
            "system is secure — only that the analysed log did not meet the configured "
            "thresholds. Lower the thresholds in the sidebar to make subtle patterns visible."
        )
        return

    st.caption(
        f"{len(alerts_df):,} alert(s) across {alerts_df['rule'].nunique()} detection rule(s). "
        "Detection is evidence-based and does not prove compromise."
    )

    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown("**Alerts by severity**")
        sev = alerts_df.groupby("severity").size().rename("count").reset_index()
        sev_chart = (
            alt.Chart(sev)
            .mark_bar()
            .encode(
                x=alt.X("count:Q", title="Alerts"),
                y=alt.Y("severity:N", title=None, sort=sev["severity"].tolist()),
                color=alt.Color(
                    "severity:N",
                    scale=alt.Scale(
                        domain=list(SEVERITY_COLORS), range=list(SEVERITY_COLORS.values())
                    ),
                    legend=None,
                ),
                tooltip=[alt.Tooltip("severity:N", title="Severity"),
                         alt.Tooltip("count:Q", title="Alerts")],
            )
        )
        st.altair_chart(style_chart(sev_chart))

    with col_b:
        st.markdown("**Alerts by detection rule**")
        rules = alerts_df.groupby("rule").size().rename("count").reset_index()
        rule_chart = (
            alt.Chart(rules)
            .mark_bar()
            .encode(
                x=alt.X("count:Q", title="Alerts"),
                y=alt.Y("rule:N", title=None, sort=rules["rule"].tolist()),
                color=alt.Color("rule:N", legend=None, scale=alt.Scale(scheme="tealblues")),
                tooltip=[alt.Tooltip("rule:N", title="Rule"),
                         alt.Tooltip("count:Q", title="Alerts")],
            )
        )
        st.altair_chart(style_chart(rule_chart))

    st.markdown("**Alert distribution over time**")
    hist = aggregate_values(alerts_df["ts"].tolist(), granularity="auto")
    if not hist.empty:
        hist_chart = (
            alt.Chart(hist)
            .mark_bar(opacity=0.85)
            .encode(
                x=alt.X("time:T", title=None, axis=alt.Axis(labelAngle=0)),
                y=alt.Y("count:Q", title="Alerts per bucket"),
                color=alt.value(PALETTE["accent"]),
                tooltip=[
                    alt.Tooltip("time:T", title="Time", format="%Y-%m-%d %H:%M"),
                    alt.Tooltip("count:Q", title="Alerts"),
                ],
            )
        )
        st.altair_chart(style_chart(hist_chart))
