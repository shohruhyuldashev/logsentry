"""Dynamic incident-report generation.

Builds a Markdown incident summary strictly from the *currently analysed* data.
No attack event, timestamp, IP, user or compromise claim is invented: every
finding is derived from the actual alerts, statistics and accepted events, and
interpretation is always distinguished from observed evidence.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from logsentry import RULES

__all__ = ["build_incident_report"]

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")

# Rule order for a stable findings section (matches the engine's own order).
_RULE_ORDER = [
    "BRUTE_FORCE",
    "PASSWORD_SPRAY",
    "DISTRIBUTED_ATTACK",
    "USERNAME_ENUMERATION",
    "SUCCESS_AFTER_FAILURES",
]

_SEVERITY_TEXT = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFO": "Informational",
}

# Defensive recommendations: what, why, benefit, limitation.
_RECOMMENDATIONS = [
    (
        "Enforce multi-factor authentication (MFA) for SSH access",
        "Passwords alone can be guessed, sprayed or reused; a second factor "
        "stops most automated credential attacks even when a password is known.",
        "Decisively raises the bar for remote and privileged accounts.",
        "Needs enrolment for each user and a fallback/recovery path; some "
        "automation (keys/service accounts) may need an alternative control.",
    ),
    (
        "Prefer SSH key-based authentication and protect the private keys",
        "Cryptographic keys are not vulnerable to password guessing or spraying.",
        "Eliminates password-guessing and reuse exposure for key-only accounts.",
        "Keys must be protected with passphrases/hardware tokens and rotated; "
        "disable password auth only after confirming recovery paths.",
    ),
    (
        "Apply rate limiting and temporary throttling (e.g. Fail2ban)",
        "Slows repeated attempts so brute-force, spray and enumeration attacks "
        "cannot complete within a practical window.",
        "Blocks automated volume attacks with low operational overhead.",
        "Use time-limited bans, not permanent lockouts — permanent lockouts "
        "enable denial-of-service against legitimate users.",
    ),
    (
        "Restrict SSH exposure with firewall allow-lists and network segmentation",
        "Reduces the attack surface to hosts and networks that genuinely need "
        "SSH, ideally behind a VPN or bastion.",
        "Cuts most opportunistic internet-wide scanning and probing.",
        "Allow-lists must be kept current; a misconfigured rule can lock out "
        "legitimate operators.",
    ),
    (
        "Centralise and retain authentication logs with reliable time sync",
        "Detection, incident scoping and timeline reconstruction all require "
        "complete, correctly time-stamped logs in one place.",
        "Enables correlation across hosts and forensic review after an event.",
        "Requires storage, retention planning and access control for the log data.",
    ),
    (
        "Alert on repeated failures, spray, enumeration and unusual successes",
        "Proactive monitoring turns the patterns LogSentry detects into a "
        "ticket before an attack succeeds.",
        "Shortens time-to-detect and provides evidence for response.",
        "Thresholds need tuning to avoid alert fatigue or missed attacks.",
    ),
    (
        "Protect privileged accounts (root, admin, service accounts)",
        "Privileged accounts are the highest-value target and the first thing "
        "attackers enumerate.",
        "Contains the impact of any single compromised account.",
        "Requires an inventory of privileged accounts and least-privilege review.",
    ),
    (
        "Investigate and rotate credentials when compromise is suspected",
        "A successful login after repeated failures needs correlation with "
        "session, command and change records before it is trusted.",
        "Prevents an already-valid credential from being reused by an attacker.",
        "Rotation is disruptive; do it when evidence justifies it, and pair it "
        "with session review rather than relying on rotation alone.",
    ),
]


def _cell(value: object, limit: int = 200) -> str:
    """Escape a value for safe placement inside a Markdown table cell."""
    text = _CONTROL.sub("?", str(value))
    text = text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")
    text = text.replace("\r", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _severity(rule: str) -> str:
    severity = RULES.get(rule, ("INFO", ""))[0]
    return _SEVERITY_TEXT.get(severity, severity)


def _detail(rule: str) -> str:
    return RULES.get(rule, ("", "Detection rule"))[1]


def build_incident_report(
    result: Mapping[str, Any],
    events: Sequence[Any],
    meta: Mapping[str, Any],
) -> str:
    """Return a complete Markdown incident summary for one analysis run.

    ``result`` is :meth:`logsentry.Analyzer.result`, ``events`` is the accepted
    event list, and ``meta`` carries filename / format / thresholds / analysis
    time.
    """
    summary = result["summary"]
    alerts = result["alerts"]
    failed_ips = result["failed_ips"]
    users = result["users"]

    total = summary["total_lines"]
    parsed = summary["parsed_entries"]
    merged = summary["merged_duplicate_lines"]
    skipped = summary["skipped_lines"]
    failed = summary["failed_logins"]
    successful = summary["successful_logins"]
    invalid = summary["invalid_user_events"]

    from .data_processing import first_seen, last_seen, unique_accounts, unique_source_ips

    n_ips = unique_source_ips(events)
    n_accounts = unique_accounts(events)
    first = first_seen(events) or "—"
    last = last_seen(events) or "—"

    rule_counts = Counter(alert["rule"] for alert in alerts)
    severity_counts = Counter(alert["severity"] for alert in alerts)

    lines: List[str] = []
    app = lines.append

    app("# Incident Summary — LogSentry Analysis")
    app("")
    app(f"> **Assessment type:** Demonstration analysis of {_cell(meta.get('filename', 'an uploaded log'))}")
    app(f"> **Analysis date:** {_cell(meta.get('analyzed_at', ''))}")
    app(f"> **Scope:** SSH authentication events only")
    app("> **Impact statement:** This analysis surfaces suspicious authentication")
    app("> patterns. It does **not**, by itself, prove that a real host was compromised.")
    app("")

    # --- 1. Executive summary -------------------------------------------------
    app("## 1. Executive Summary")
    app("")
    if parsed == 0:
        app("No SSH authentication events were parsed from the supplied input. "
            "No security findings can be reported for this data.")
    else:
        app(f"Across {total:,} input line(s), {parsed:,} SSH authentication event(s) "
            f"were parsed: {successful:,} successful login(s) and {failed:,} failed "
            f"attempt(s). The analysis recorded {n_accounts:,} distinct account(s) and "
            f"{n_ips:,} distinct source IP address(es).")
        app("")
        if alerts:
            app(f"The detection engine raised **{len(alerts):,} alert(s)** across "
                f"{len(rule_counts)} detection rule(s)"
                f"{' (severity: ' + ', '.join(f'{n} {s}' for s, n in sorted(severity_counts.items())) + ')' if severity_counts else ''}."
            )
            top_rule, top_n = rule_counts.most_common(1)[0]
            app(f"The most common finding is **{top_rule}** ({top_n} alert(s)).")
            if rule_counts.get("SUCCESS_AFTER_FAILURES"):
                app("A **successful login after repeated failures** was observed; this "
                    "requires investigation but is not proof of compromise.")
        else:
            app("No detection thresholds were exceeded, so no alerts were raised. "
                "This does not prove the environment is secure.")
    app("")

    # --- 2. Scope and data source --------------------------------------------
    app("## 2. Scope and Data Source")
    app("")
    app("| Field | Value |")
    app("|---|---|")
    app(f"| Input file | `{_cell(meta.get('filename', '—'))}` |")
    app(f"| Log format | `{_cell(meta.get('log_format', 'auto'))}` |")
    if meta.get("year") is not None:
        app(f"| Syslog year | {meta['year']} |")
    app(f"| Analysis date | {_cell(meta.get('analyzed_at', '—'))} |")
    app(f"| Total input lines | {total:,} |")
    app(f"| Parsed authentication events | {parsed:,} |")
    app(f"| Skipped / unsupported lines | {skipped:,} |")
    app(f"| Merged duplicate lines | {merged:,} |")
    app(f"| Out-of-order lines (time clamped) | {summary['out_of_order_lines']:,} |")
    app(f"| Event window | {first} → {last} |")
    app("")
    app("### Detection configuration")
    app("")
    thresholds = meta.get("thresholds", {})
    app("| Threshold | Value |")
    app("|---|---|")
    app(f"| Detection window | {thresholds.get('window_minutes', '—')} minute(s) |")
    app(f"| Brute force (failures per IP+account) | {thresholds.get('brute_force', '—')} |")
    app(f"| Password spray (accounts per IP) | {thresholds.get('spray', '—')} |")
    app(f"| Distributed attack (IPs per account) | {thresholds.get('distributed', '—')} |")
    app(f"| Username enumeration (invalid users per IP) | {thresholds.get('enumeration', '—')} |")
    app(f"| Success after failures | {thresholds.get('compromise', '—')} |")
    app("")
    app(f"**Accounting check:** {parsed:,} parsed + {merged:,} merged + {skipped:,} "
        f"skipped = {parsed + merged + skipped:,} total. "
        f"({'Reconciled' if parsed + merged + skipped == total else 'MISMATCH — review parser settings'}).")
    app("")

    # --- 3. Incident timeline -------------------------------------------------
    app("## 3. Incident Timeline")
    app("")
    if not alerts:
        app("No detection alerts, and therefore no significant incident events, were recorded.")
    else:
        app("The following detection events are shown in the order they were observed:")
        app("")
        app("| Time | Rule (severity) | Source | Account | Signals | Interpretation |")
        app("|---|---|---|---|---|---|")
        for alert in alerts:
            app(f"| {_cell(alert['time'])} | {_cell(alert['rule'])} "
                f"({_cell(_severity(alert['rule']))}) | `{_cell(alert['ip'])}` | "
                f"`{_cell(alert['user'])}` | {alert['count']} | {_cell(_detail(alert['rule']))} |")
    app("")

    # --- 4. Findings ---------------------------------------------------------
    app("## 4. Findings")
    app("")
    if not alerts:
        app("No findings met the configured detection thresholds.")
    else:
        app("| # | Rule | Severity | Alerts | Evidence |")
        app("|---|---|---|---|---|")
        idx = 0
        for rule in _RULE_ORDER:
            if rule not in rule_counts:
                continue
            idx += 1
            matching = [a for a in alerts if a["rule"] == rule]
            evidence = _rule_evidence(rule, matching)
            app(f"| {idx} | {_cell(rule)} | {_cell(_severity(rule))} | "
                f"{len(matching)} | {_cell(evidence)} |")
        app("")
        app("### Finding details")
        app("")
        for rule in _RULE_ORDER:
            if rule not in rule_counts:
                continue
            matching = [a for a in alerts if a["rule"] == rule]
            app(f"**{rule}** — {_severity(rule)} ({len(matching)} alert(s))")
            app("")
            app(f"- *Explanation:* {_detail(rule)}")
            app(f"- *Evidence:* {_rule_evidence(rule, matching)}.")
            app("- *Confidence:* Detected from log signals only. The sample is synthetic "
                "and detection thresholds are configurable; this is an observed pattern, "
                "not proof of an identified attacker.")
            app("")
    app("")

    # --- 5. Impact assessment ------------------------------------------------
    app("## 5. Impact Assessment")
    app("")
    _impact_lines(app, rule_counts, failed, successful)
    app("")

    # --- 6. Root cause / possible attack scenario ----------------------------
    app("## 6. Root Cause / Possible Attack Scenario")
    app("")
    _scenario_lines(app, rule_counts)
    app("")

    # --- 7. Defensive recommendations ---------------------------------------
    app("## 7. Defensive Recommendations")
    app("")
    app("Each recommendation lists what to implement, why it matters, the expected "
        "benefit, and a practical limitation.")
    app("")
    for number, (what, why, benefit, limitation) in enumerate(_RECOMMENDATIONS, start=1):
        app(f"**{number}. {what}**")
        app("")
        app(f"- *What:* {what}.")
        app(f"- *Why:* {why}")
        app(f"- *Benefit:* {benefit}")
        app(f"- *Limitation:* {limitation}")
        app("")
    if rule_counts.get("SUCCESS_AFTER_FAILURES"):
        app("> **Priority:** a successful login after repeated failures was detected. "
            "Verify the account owner, source address, login time, session activity and "
            "any subsequent privilege changes before treating it as legitimate; rotate "
            "credentials or revoke keys if unauthorised use is confirmed.")
        app("")

    # --- 8. Conclusion -------------------------------------------------------
    app("## 8. Conclusion")
    app("")
    if parsed == 0:
        app("No SSH authentication activity was available to assess.")
    elif alerts:
        app(f"The analysed data shows {failed:,} failed and {successful:,} successful "
            f"authentication attempt(s), with {len(alerts):,} detection alert(s) across "
            f"{len(rule_counts)} rule(s). The observed patterns are consistent with "
            "automated credential attacks and warrant review, especially any "
            "success-after-failures sequences. Layered controls — MFA, key-based "
            "authentication, rate limiting, restricted exposure, centralised logging "
            "and alerting — materially reduce this exposure.")
    else:
        app("The analysed data did not exceed any configured detection threshold. "
            "Continued monitoring and the layered controls below are still recommended.")
    app("")

    # --- 9. Ethical and analytical limitations -------------------------------
    app("## 9. Ethical and Analytical Limitations")
    app("")
    app("- The analysed data is **synthetic training data** unless otherwise stated; "
        "documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, "
        "`2001:db8::/32`) are not real attack attribution.")
    app("- Log-based indicators **do not prove compromise**. A successful login after "
        "failures is an event to investigate, not a confirmed breach.")
    app("- Findings depend on the available logs and the configured detection "
        "thresholds; absence of an alert does not mean absence of risk.")
    app("- No geolocation, reputation, ASN or threat-intelligence enrichment is used; "
        "IP classification describes address type only, never intent.")
    app("")
    app("---")
    app("**Generated by:** LogSentry Week 4 dashboard and detection pipeline.")

    return "\n".join(lines)


def _rule_evidence(rule: str, alerts: Sequence[Mapping[str, Any]]) -> str:
    """One-line evidence summary for a rule's alerts (values sanitised)."""
    if rule == "BRUTE_FORCE":
        pairs = {(a["ip"], a["user"]) for a in alerts}
        sample = ", ".join(f"`{_cell(u)}` ← `{_cell(ip)}`" for ip, u in sorted(pairs)[:3])
        return f"Repeated failures per IP+account: {sample}"
    if rule == "PASSWORD_SPRAY":
        ips = sorted({a["ip"] for a in alerts})
        sample = ", ".join(f"`{_cell(ip)}`" for ip in ips[:3])
        return f"Source IP(s) failed against many accounts: {sample}"
    if rule == "DISTRIBUTED_ATTACK":
        users = sorted({a["user"] for a in alerts})
        sample = ", ".join(f"`{_cell(u)}`" for u in users[:3])
        return f"Account(s) targeted from many IPs: {sample}"
    if rule == "USERNAME_ENUMERATION":
        ips = sorted({a["ip"] for a in alerts})
        sample = ", ".join(f"`{_cell(ip)}`" for ip in ips[:3])
        return f"Source IP(s) probed many nonexistent usernames: {sample}"
    if rule == "SUCCESS_AFTER_FAILURES":
        pairs = sorted({(a["ip"], a["user"]) for a in alerts})
        sample = ", ".join(f"`{_cell(u)}` ← `{_cell(ip)}`" for ip, u in pairs[:3])
        return f"Success followed failures for: {sample}"
    return "Detection rule triggered."


def _impact_lines(app: Any, rule_counts: Mapping[str, int], failed: int, successful: int) -> None:
    app(f"The failed attempts ({failed:,}) suggest active credential-guessing or "
        "scanning activity against the analysed host(s).")
    if rule_counts.get("SUCCESS_AFTER_FAILURES"):
        app("- **Potential unauthorised access:** a success followed failures for the same "
            "account and source. This is the highest-priority item to validate; it is not "
            "automatic proof of compromise.")
    if rule_counts.get("BRUTE_FORCE") or rule_counts.get("PASSWORD_SPRAY"):
        app("- **Credential compromise risk:** repeated failures against one account, or one "
            "source failing against many accounts, may indicate password guessing or reuse.")
    if rule_counts.get("USERNAME_ENUMERATION"):
        app("- **Account enumeration:** probing many nonexistent usernames can reveal valid "
            "account names for later targeted attacks.")
    if rule_counts.get("DISTRIBUTED_ATTACK"):
        app("- **Distributed targeting:** one account receiving failures from many sources "
            "suggests a coordinated or botnet-assisted attack.")
    if successful:
        app("- **Privileged-account exposure:** successful logins should be correlated with "
            "expected access; privileged accounts such as `root`/`admin` deserve particular "
            "scrutiny.")


def _scenario_lines(app: Any, rule_counts: Mapping[str, int]) -> None:
    parts: List[str] = []
    if rule_counts.get("BRUTE_FORCE"):
        parts.append("repeated password failures against a single account from one source "
                     "(brute force)")
    if rule_counts.get("PASSWORD_SPRAY"):
        parts.append("one source attempting a small set of passwords across many accounts "
                     "(password spraying)")
    if rule_counts.get("USERNAME_ENUMERATION"):
        parts.append("probing of nonexistent usernames (enumeration)")
    if rule_counts.get("DISTRIBUTED_ATTACK"):
        parts.append("many source addresses targeting one account (distributed attack)")
    if rule_counts.get("SUCCESS_AFTER_FAILURES"):
        parts.append("a successful login after repeated failures for the same account and source")
    if not parts:
        app("No single attack pattern dominated the observed activity.")
        return
    if len(parts) == 1:
        app(f"The pattern most consistent with the data is {parts[0]}.")
    else:
        app("The data is consistent with a combination of techniques: " +
            "; ".join(parts) + ".")
    app("This does not establish the attacker's identity or intent; it describes "
        "observable behaviour only.")
