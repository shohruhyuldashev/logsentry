"""Transparent, evidence-based risk indicator for source IPs.

This is **not** a scientific risk score and **not** a claim of compromise.  It
is a small, documented heuristic that turns three observable facts into a
High / Medium / Low triage label:

* ``failed`` — number of failed attempts from the address;
* ``targeted_users`` — how many distinct accounts the address targeted;
* ``in_alerts`` — whether the address appears in at least one detection alert.

Network classification is deliberately *not* a factor: a private or
documentation address is not automatically more or less dangerous than a public
one.
"""

from __future__ import annotations

from typing import Dict

__all__ = ["RISK_ORDER", "RISK_LABELS", "risk_level"]

RISK_ORDER = ["High", "Medium", "Low"]

RISK_LABELS: Dict[str, str] = {
    "High": "High — appears in a detection alert or shows high failure volume / breadth",
    "Medium": "Medium — moderate failure volume or targets more than one account",
    "Low": "Low — low failure volume against a single account",
}


def risk_level(failed: int, targeted_users: int, in_alerts: bool) -> str:
    """Return ``High`` / ``Medium`` / ``Low`` from observable evidence only."""
    if in_alerts or failed >= 10 or targeted_users >= 5:
        return "High"
    if failed >= 5 or targeted_users >= 2:
        return "Medium"
    return "Low"
