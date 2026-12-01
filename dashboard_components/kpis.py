"""Executive-summary KPI cards.

Every value is computed from the actual analysis result; nothing is hardcoded.
"""

from __future__ import annotations

from typing import List, Mapping, Optional, Sequence

import streamlit as st

from dashboard_utils.data_processing import unique_accounts, unique_source_ips

__all__ = ["render_kpis"]


def _card(
    label: str, value: str, sub: Optional[str] = None, accent: str = "accent"
) -> str:
    return (
        f'<div class="ls-kpi ls-kpi--{accent}">'
        f'<div class="ls-kpi-label">{label}</div>'
        f'<div class="ls-kpi-value">{value}</div>'
        + (f'<div class="ls-kpi-sub">{sub}</div>' if sub else "")
        + "</div>"
    )


def _pct(part: int, whole: int) -> str:
    return f"{part / whole * 100:.1f}%" if whole else "—"


def render_kpis(result: Mapping[str, object], events: Sequence[object]) -> None:
    """Render primary and contextual KPI cards."""
    summary = result["summary"]
    total = summary["total_lines"]
    parsed = summary["parsed_entries"]
    successful = summary["successful_logins"]
    failed = summary["failed_logins"]
    invalid = summary["invalid_user_events"]
    skipped = summary["skipped_lines"]
    merged = summary["merged_duplicate_lines"]
    n_alerts = len(result["alerts"])
    n_ips = unique_source_ips(events)
    n_accounts = unique_accounts(events)

    primary: List[str] = [
        _card("Total log lines", f"{total:,}", "raw input", "muted"),
        _card(
            "Parsed auth events",
            f"{parsed:,}",
            f"{_pct(parsed, total)} of lines",
            "accent",
        ),
        _card(
            "Successful logins",
            f"{successful:,}",
            f"{_pct(successful, parsed)} of events",
            "success",
        ),
        _card(
            "Failed logins",
            f"{failed:,}",
            f"{_pct(failed, parsed)} of events",
            "critical" if failed else "muted",
        ),
        _card(
            "Security alerts",
            f"{n_alerts:,}",
            "detection events",
            "critical" if n_alerts else "success",
        ),
    ]

    contextual: List[str] = [
        _card("Invalid-user attempts", f"{invalid:,}", "nonexistent accounts", "high" if invalid else "muted"),
        _card("Unique source IPs", f"{n_ips:,}", "distinct addresses", "accent"),
        _card("Unique accounts", f"{n_accounts:,}", "targeted usernames", "accent"),
        _card("Skipped lines", f"{skipped:,}", "unsupported / malformed", "muted"),
        _card("Merged duplicates", f"{merged:,}", "Invalid-user pairs", "muted"),
    ]

    st.markdown(
        '<div class="ls-kpi-row">' + "".join(primary) + "</div>",
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="ls-kpi-row">' + "".join(contextual) + "</div>",
        unsafe_allow_html=True,
    )

    # Accounting invariant, shown so any parser mismatch is never hidden.
    accounted = parsed + merged + skipped
    state = "reconciled" if accounted == total else "MISMATCH"
    color = "#34d399" if accounted == total else "#ef4444"
    st.caption(
        f"Accounting check: {parsed:,} parsed + {merged:,} merged + {skipped:,} "
        f"skipped = {accounted:,} vs {total:,} total lines — "
        f'<span style="color:{color};font-weight:600;">{state}</span>.',
        unsafe_allow_html=True,
    )
