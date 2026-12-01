"""Evidence-based attack-pattern observations (cross-cutting insights)."""

from __future__ import annotations

from typing import Mapping, Sequence

import pandas as pd
import streamlit as st

__all__ = ["render_insights"]


def render_insights(result: Mapping[str, object], alerts_df: pd.DataFrame) -> None:
    """Render a short, evidence-based list of cross-event observations."""
    st.subheader("Attack pattern insights")

    failed_ips = result["failed_ips"]
    users = result["users"]
    observations: list = []

    top_sprayers = sorted(failed_ips, key=lambda r: (-r["targeted_users"], -r["failed"]))[:3]
    top_sprayers = [r for r in top_sprayers if r["targeted_users"] >= 2]
    if top_sprayers:
        text = ", ".join(
            f"`{r['ip']}` ({r['targeted_users']} accounts)" for r in top_sprayers
        )
        observations.append(f"**One source → many accounts:** {text} failed against "
                            "multiple accounts (password-spray behaviour).")

    top_targets = sorted(users, key=lambda r: (-r["unique_ips"], -r["failed"]))[:3]
    top_targets = [r for r in top_targets if r["unique_ips"] >= 2]
    if top_targets:
        text = ", ".join(
            f"`{r['user']}` ({r['unique_ips']} IPs)" for r in top_targets
        )
        observations.append(f"**One account ← many sources:** {text} received failures "
                            "from multiple IPs (distributed-attack behaviour).")

    if not alerts_df.empty:
        saf = alerts_df[alerts_df["rule"] == "SUCCESS_AFTER_FAILURES"]
        if not saf.empty:
            observations.append(
                f"**Success after failures:** {len(saf)} event(s) where a successful "
                "login followed repeated failures for the same account and source — "
                "priority for investigation."
            )
        enum = alerts_df[alerts_df["rule"] == "USERNAME_ENUMERATION"]
        if not enum.empty:
            ips = ", ".join(f"`{ip}`" for ip in sorted(enum["ip"].unique())[:3])
            observations.append(f"**Invalid-username probing:** {ips} attempted "
                               "multiple nonexistent usernames (enumeration).")
        brute = alerts_df[alerts_df["rule"] == "BRUTE_FORCE"]
        if not brute.empty:
            pairs = ", ".join(
                f"`{u}` ← `{ip}`" for ip, u in sorted(set(zip(brute["ip"], brute["user"])))[:3]
            )
            observations.append(f"**Repeated failures per IP+account:** {pairs} "
                               "(brute-force behaviour).")

    if not observations:
        st.info("No cross-event patterns were detected beyond the configured thresholds.")
        return

    for observation in observations:
        st.markdown(f"- {observation}")

    st.caption(
        "These observations are derived from the analysed data and are labelled as "
        "behaviour, not attribution. They do not claim the identity or intent of any actor."
    )
