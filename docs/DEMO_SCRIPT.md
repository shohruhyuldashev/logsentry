# LogSentry — 60-Second Demonstration Script

A truthful, real-application walkthrough. Use the bundled synthetic sample
`sample_syslog_auth.log` (clearly labelled training data) and record the actual
screen — do not fabricate numbers.

**Recommended settings:** 1920×1080, 16:9, full-screen browser, dark dashboard
theme, cursor visible. Record at 1080p/30fps.

---

## Script

| Time | Screen action | Narration |
|---|---|---|
| 0–5 s | Open the dashboard on the title. | "This is LogSentry — a security-analytics dashboard that turns raw Linux SSH authentication logs into readable attack intelligence." |
| 5–12 s | In the sidebar choose `sample_syslog_auth.log` (the bundled training sample). Point at the KPI cards as they appear. | "I'll load a bundled synthetic sample. The dashboard validates the upload, then analyses it locally in memory — nothing leaves the machine." |
| 12–22 s | Move across the ten KPI cards and the accounting line. | "Here are the executive KPIs: total lines, parsed events, successful and failed logins, security alerts, unique IPs and accounts. Note the accounting check at the bottom — parsed plus merged plus skipped always equals total." |
| 22–32 s | Open the **Activity** tab; toggle the time aggregation and point at the peak. | "The authentication timeline groups failed and successful logins over time. I can switch aggregation from minutes to hours, and the tooltip shows exact counts per bucket." |
| 32–42 s | Open **Detection**, then **IP Intelligence**. | "Detection analytics shows all five rules — brute force, spray, distributed attack, enumeration and success-after-failures — with severity. The IP table classifies each source accurately: documentation, private, public, loopback and more." |
| 42–52 s | Open **Incident**; click the Markdown download. | "Finally, LogSentry generates a dataset-consistent incident summary — timeline, findings, impact, and defensive recommendations — ready to download as Markdown." |
| 52–60 s | Switch to the GitHub repository page. | "The full project — CLI engine, dashboard, tests and documentation — is on GitHub. Thank you for watching." |

---

## Short subtitle / transcript version

> LogSentry is a security-analytics dashboard that turns raw SSH authentication
> logs into readable attack intelligence. I'll load a bundled synthetic sample —
> it's validated and analysed locally in memory. The KPIs summarise parsed events,
> logins, alerts, and unique IPs and accounts, with an accounting check that always
> reconciles. The timeline groups failed and successful logins over time with
> switchable aggregation. Detection analytics covers all five rules with severity,
> and the IP table classifies each source accurately. LogSentry also generates a
> dataset-consistent incident summary with findings and defensive recommendations,
> downloadable as Markdown. The full project is on GitHub.

---

## Recording checklist

- [ ] Dark dashboard theme is active (default).
- [ ] Synthetic sample only — no real usernames, hostnames or public IPs shown.
- [ ] Cursor movements are slow and deliberate.
- [ ] Each of the six tabs is opened at least once.
- [ ] The incident-summary download button is shown (not necessarily clicked).
- [ ] No terminal output, credentials or private browser tabs are visible.
- [ ] Audio is clear; keep narration under 60 seconds.

## Suggested cursor movements

1. Start on the title, pause.
2. Click the sample radio button in the sidebar-adjacent picker.
3. Sweep left-to-right across the KPI cards, then stop on the accounting line.
4. Click the **Activity** tab, hover the timeline peak.
5. Click **Detection**, then **IP Intelligence**; hover one classification cell.
6. Click **Incident**, hover the download button.
7. Cut to GitHub.
