# Incident Summary — LogSentry Analysis

> **Assessment type:** Demonstration analysis of sample_syslog_auth.log
> **Analysis date:** 2026-12-01
> **Scope:** SSH authentication events only
> **Impact statement:** This analysis surfaces suspicious authentication
> patterns. It does **not**, by itself, prove that a real host was compromised.

## 1. Executive Summary

Across 32 input line(s), 25 SSH authentication event(s) were parsed: 2 successful login(s) and 23 failed attempt(s). The analysis recorded 14 distinct account(s) and 11 distinct source IP address(es).

The detection engine raised **5 alert(s)** across 5 detection rule(s) (severity: 1 CRITICAL, 3 HIGH, 1 MEDIUM).
The most common finding is **BRUTE_FORCE** (1 alert(s)).
A **successful login after repeated failures** was observed; this requires investigation but is not proof of compromise.

## 2. Scope and Data Source

| Field | Value |
|---|---|
| Input file | `sample_syslog_auth.log` |
| Log format | `syslog` |
| Syslog year | 2026 |
| Analysis date | 2026-12-01 |
| Total input lines | 32 |
| Parsed authentication events | 25 |
| Skipped / unsupported lines | 2 |
| Merged duplicate lines | 5 |
| Out-of-order lines (time clamped) | 0 |
| Event window | 2026-11-30 09:01:10 → 2026-11-30 09:21:14 |

### Detection configuration

| Threshold | Value |
|---|---|
| Detection window | 15 minute(s) |
| Brute force (failures per IP+account) | 5 |
| Password spray (accounts per IP) | 6 |
| Distributed attack (IPs per account) | 6 |
| Username enumeration (invalid users per IP) | 5 |
| Success after failures | 3 |

**Accounting check:** 25 parsed + 5 merged + 2 skipped = 32 total. (Reconciled).

## 3. Incident Timeline

The following detection events are shown in the order they were observed:

| Time | Rule (severity) | Source | Account | Signals | Interpretation |
|---|---|---|---|---|---|
| Nov 30 09:01:58 | BRUTE_FORCE (Critical) | `203.0.113.10` | `admin` | 5 | Repeated failures against one account from one source IP. |
| Nov 30 09:02:15 | SUCCESS_AFTER_FAILURES (High) | `203.0.113.10` | `admin` | 5 | Successful login followed repeated failures for the same account and source IP. |
| Nov 30 09:05:56 | PASSWORD_SPRAY (High) | `198.51.100.20` | `*` | 6 | One source IP failed against many different accounts. |
| Nov 30 09:10:45 | USERNAME_ENUMERATION (Medium) | `192.0.2.30` | `*` | 5 | One source IP attempted many nonexistent usernames. |
| Nov 30 09:15:56 | DISTRIBUTED_ATTACK (High) | `*` | `operator` | 6 | One account received failures from many different source IPs. |

## 4. Findings

| # | Rule | Severity | Alerts | Evidence |
|---|---|---|---|---|
| 1 | BRUTE_FORCE | Critical | 1 | Repeated failures per IP+account: `admin` ← `203.0.113.10` |
| 2 | PASSWORD_SPRAY | High | 1 | Source IP(s) failed against many accounts: `198.51.100.20` |
| 3 | DISTRIBUTED_ATTACK | High | 1 | Account(s) targeted from many IPs: `operator` |
| 4 | USERNAME_ENUMERATION | Medium | 1 | Source IP(s) probed many nonexistent usernames: `192.0.2.30` |
| 5 | SUCCESS_AFTER_FAILURES | High | 1 | Success followed failures for: `admin` ← `203.0.113.10` |

### Finding details

**BRUTE_FORCE** — Critical (1 alert(s))

- *Explanation:* Repeated failures against one account from one source IP.
- *Evidence:* Repeated failures per IP+account: `admin` ← `203.0.113.10`.
- *Confidence:* Detected from log signals only. The sample is synthetic and detection thresholds are configurable; this is an observed pattern, not proof of an identified attacker.

**PASSWORD_SPRAY** — High (1 alert(s))

- *Explanation:* One source IP failed against many different accounts.
- *Evidence:* Source IP(s) failed against many accounts: `198.51.100.20`.
- *Confidence:* Detected from log signals only. The sample is synthetic and detection thresholds are configurable; this is an observed pattern, not proof of an identified attacker.

**DISTRIBUTED_ATTACK** — High (1 alert(s))

- *Explanation:* One account received failures from many different source IPs.
- *Evidence:* Account(s) targeted from many IPs: `operator`.
- *Confidence:* Detected from log signals only. The sample is synthetic and detection thresholds are configurable; this is an observed pattern, not proof of an identified attacker.

**USERNAME_ENUMERATION** — Medium (1 alert(s))

- *Explanation:* One source IP attempted many nonexistent usernames.
- *Evidence:* Source IP(s) probed many nonexistent usernames: `192.0.2.30`.
- *Confidence:* Detected from log signals only. The sample is synthetic and detection thresholds are configurable; this is an observed pattern, not proof of an identified attacker.

**SUCCESS_AFTER_FAILURES** — High (1 alert(s))

- *Explanation:* Successful login followed repeated failures for the same account and source IP.
- *Evidence:* Success followed failures for: `admin` ← `203.0.113.10`.
- *Confidence:* Detected from log signals only. The sample is synthetic and detection thresholds are configurable; this is an observed pattern, not proof of an identified attacker.


## 5. Impact Assessment

The failed attempts (23) suggest active credential-guessing or scanning activity against the analysed host(s).
- **Potential unauthorised access:** a success followed failures for the same account and source. This is the highest-priority item to validate; it is not automatic proof of compromise.
- **Credential compromise risk:** repeated failures against one account, or one source failing against many accounts, may indicate password guessing or reuse.
- **Account enumeration:** probing many nonexistent usernames can reveal valid account names for later targeted attacks.
- **Distributed targeting:** one account receiving failures from many sources suggests a coordinated or botnet-assisted attack.
- **Privileged-account exposure:** successful logins should be correlated with expected access; privileged accounts such as `root`/`admin` deserve particular scrutiny.

## 6. Root Cause / Possible Attack Scenario

The data is consistent with a combination of techniques: repeated password failures against a single account from one source (brute force); one source attempting a small set of passwords across many accounts (password spraying); probing of nonexistent usernames (enumeration); many source addresses targeting one account (distributed attack); a successful login after repeated failures for the same account and source.
This does not establish the attacker's identity or intent; it describes observable behaviour only.

## 7. Defensive Recommendations

Each recommendation lists what to implement, why it matters, the expected benefit, and a practical limitation.

**1. Enforce multi-factor authentication (MFA) for SSH access**

- *What:* Enforce multi-factor authentication (MFA) for SSH access.
- *Why:* Passwords alone can be guessed, sprayed or reused; a second factor stops most automated credential attacks even when a password is known.
- *Benefit:* Decisively raises the bar for remote and privileged accounts.
- *Limitation:* Needs enrolment for each user and a fallback/recovery path; some automation (keys/service accounts) may need an alternative control.

**2. Prefer SSH key-based authentication and protect the private keys**

- *What:* Prefer SSH key-based authentication and protect the private keys.
- *Why:* Cryptographic keys are not vulnerable to password guessing or spraying.
- *Benefit:* Eliminates password-guessing and reuse exposure for key-only accounts.
- *Limitation:* Keys must be protected with passphrases/hardware tokens and rotated; disable password auth only after confirming recovery paths.

**3. Apply rate limiting and temporary throttling (e.g. Fail2ban)**

- *What:* Apply rate limiting and temporary throttling (e.g. Fail2ban).
- *Why:* Slows repeated attempts so brute-force, spray and enumeration attacks cannot complete within a practical window.
- *Benefit:* Blocks automated volume attacks with low operational overhead.
- *Limitation:* Use time-limited bans, not permanent lockouts — permanent lockouts enable denial-of-service against legitimate users.

**4. Restrict SSH exposure with firewall allow-lists and network segmentation**

- *What:* Restrict SSH exposure with firewall allow-lists and network segmentation.
- *Why:* Reduces the attack surface to hosts and networks that genuinely need SSH, ideally behind a VPN or bastion.
- *Benefit:* Cuts most opportunistic internet-wide scanning and probing.
- *Limitation:* Allow-lists must be kept current; a misconfigured rule can lock out legitimate operators.

**5. Centralise and retain authentication logs with reliable time sync**

- *What:* Centralise and retain authentication logs with reliable time sync.
- *Why:* Detection, incident scoping and timeline reconstruction all require complete, correctly time-stamped logs in one place.
- *Benefit:* Enables correlation across hosts and forensic review after an event.
- *Limitation:* Requires storage, retention planning and access control for the log data.

**6. Alert on repeated failures, spray, enumeration and unusual successes**

- *What:* Alert on repeated failures, spray, enumeration and unusual successes.
- *Why:* Proactive monitoring turns the patterns LogSentry detects into a ticket before an attack succeeds.
- *Benefit:* Shortens time-to-detect and provides evidence for response.
- *Limitation:* Thresholds need tuning to avoid alert fatigue or missed attacks.

**7. Protect privileged accounts (root, admin, service accounts)**

- *What:* Protect privileged accounts (root, admin, service accounts).
- *Why:* Privileged accounts are the highest-value target and the first thing attackers enumerate.
- *Benefit:* Contains the impact of any single compromised account.
- *Limitation:* Requires an inventory of privileged accounts and least-privilege review.

**8. Investigate and rotate credentials when compromise is suspected**

- *What:* Investigate and rotate credentials when compromise is suspected.
- *Why:* A successful login after repeated failures needs correlation with session, command and change records before it is trusted.
- *Benefit:* Prevents an already-valid credential from being reused by an attacker.
- *Limitation:* Rotation is disruptive; do it when evidence justifies it, and pair it with session review rather than relying on rotation alone.

> **Priority:** a successful login after repeated failures was detected. Verify the account owner, source address, login time, session activity and any subsequent privilege changes before treating it as legitimate; rotate credentials or revoke keys if unauthorised use is confirmed.

## 8. Conclusion

The analysed data shows 23 failed and 2 successful authentication attempt(s), with 5 detection alert(s) across 5 rule(s). The observed patterns are consistent with automated credential attacks and warrant review, especially any success-after-failures sequences. Layered controls — MFA, key-based authentication, rate limiting, restricted exposure, centralised logging and alerting — materially reduce this exposure.

## 9. Ethical and Analytical Limitations

- The analysed data is **synthetic training data** unless otherwise stated; documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) are not real attack attribution.
- Log-based indicators **do not prove compromise**. A successful login after failures is an event to investigate, not a confirmed breach.
- Findings depend on the available logs and the configured detection thresholds; absence of an alert does not mean absence of risk.
- No geolocation, reputation, ASN or threat-intelligence enrichment is used; IP classification describes address type only, never intent.

---
**Generated by:** LogSentry Week 4 dashboard and detection pipeline.