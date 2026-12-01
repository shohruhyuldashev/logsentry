# LogSentry — SSH Authentication Monitoring & Brute-force Detection

LogSentry analyses Linux SSH authentication logs, summarises login activity and
detects attacks with sliding time windows. The core engine is a single Python
file using only the standard library (Python 3.8+); Week 4 adds a professional
Streamlit security-analytics dashboard on top of it.

Built for the **SkillMe Cybersecurity Virtual Internship**:

- **Week 2** — repeated failed-login detection.
- **Week 3** — real log formats (syslog / RFC3339), alert reports (CSV/JSON).
- **Week 4** — SOC-style dashboard, IP intelligence, incident summary.

> **Ethical use:** analyse only logs you own or are explicitly authorised to
> review. The bundled samples contain fictional accounts and documentation or
> private IP addresses only. Do not commit real usernames, hostnames, public IP
> addresses, tokens or other personal data.

---

## Problem statement

Linux hosts routinely log SSH authentication attempts to `/var/log/auth.log`
(and its rotated `.gz` archives). A single exposed host can receive hundreds of
automated login probes a day. Reading that log by hand is slow and error-prone;
an analyst needs a tool that can:

1. Parse real-world log formats (project / syslog / RFC3339) and tolerate
   malformed or hostile lines,
2. Detect brute force, password spraying, distributed attacks, username
   enumeration and success-after-failures sequences,
3. Present the result as readable security intelligence — metrics, timelines,
   IP/account tables and an incident summary.

LogSentry solves the first two in a streaming, bounded-memory CLI and the third
in a self-hosted dashboard.

---

## Features

### CLI engine (`logsentry.py`)

- Parses **project**, **syslog** and **RFC3339** logs, with automatic format
  detection per line.
- Handles IPv4/IPv6 (IPv4-mapped IPv6 collapses to IPv4), `sshd-session`
  (OpenSSH 9.8+), and every SSH auth method.
- Merges sshd's duplicate `Invalid user` / `Failed password` pair into one event.
- Sliding-window detectors with cooldown: `BRUTE_FORCE`, `PASSWORD_SPRAY`,
  `DISTRIBUTED_ATTACK`, `USERNAME_ENUMERATION`, `SUCCESS_AFTER_FAILURES`.
- CSV and JSON alert/report exports with spreadsheet-formula-injection safety.
- `.gz` and stdin input, `--follow` (tail-style live monitoring), bounded memory.

### Dashboard (Week 4)

- **Upload validation** — size, encoding, binary detection, corrupt-gzip and
  decompression-bomb protection; uploaded logs are never written to disk.
- **Executive summary** — KPI cards for lines, parsed events, successful/failed
  logins, invalid-user attempts, alerts, unique IPs/accounts, skipped/merged.
- **Authentication timeline** — failed vs successful logins with automatic or
  manual time aggregation (1 min / 5 min / 15 min / 1 h), Altair tooltips.
- **Detection analytics** — per-rule overview, alerts-by-severity, alerts-by-rule
  and alert distribution over time.
- **IP intelligence** — accurate IP classification (RFC1918, public, loopback,
  link-local, multicast, reserved, documentation/testing, CGNAT, benchmark) and a
  transparent, evidence-based risk indicator.
- **User analytics** — per-account attempts, success rate, unique IPs, search and
  privileged-account flagging.
- **Alerts explorer** — filters (severity, rule, IP, username), timestamp sorting,
  row drill-down, and CSV/JSON export.
- **Incident summary** — a Markdown incident report generated dynamically from the
  analysed data (never fabricated), downloadable alongside an analysis JSON.
- **Bundled training samples** — one-click demo loading of synthetic data.

---

## Architecture overview

```
                    ┌──────────────────────────────────────────────┐
 raw log ─────────► │  logsentry.py (streaming pipeline)           │
 (.log/.gz/stdin)   │  parse → order guard → duplicate filter      │
                    │  → stats → sliding-window detectors          │
                    └──────────────┬───────────────────────────────┘
                                   │ one Analyzer pass = single source of truth
                                   ▼
                    ┌──────────────────────────────────────────────┐
                    │  dashboard.py (Streamlit)                    │
                    │  KPIs · timeline · detection · IP · users    │
                    │  alerts · incident summary (all read the     │
                    │  same result + accepted-event list)          │
                    └──────────────────────────────────────────────┘
```

The dashboard does **not** re-parse the log with a second parser. It runs one
`Analyzer` pass and collects the accepted events via an `on_event` callback, so
the timeline and every KPI agree with the alert table. The accounting invariant

```
parsed_entries + merged_duplicate_lines + skipped_lines = total_lines
```

is asserted in the UI and tested.

---

## Repository structure

```
logsentry/
├── logsentry.py                 # core streaming engine (stdlib only)
├── test_logsentry.py            # Week 2/3 regression suite (59 tests)
├── generate_sample_log.py       # reproducible sample generator
├── sample_auth.log              # 1,000-line project-format sample
├── sample_syslog_auth.log       # compact 5-scenario syslog sample
│
├── dashboard.py                 # Streamlit app (Week 4)
├── dashboard_components/        # Streamlit UI sections (theme, KPIs, …)
├── dashboard_utils/             # pure logic (IP class, timeline, report, …)
├── test_dashboard.py            # Week 4 integration tests
├── test_ip_classifier.py        # IP classification tests
├── test_timeline.py             # timeline + event-callback tests
├── test_incident_report.py      # incident-report tests
├── test_dashboard_data.py       # data processing / validation / export tests
│
├── INCIDENT.md                  # sample incident summary
├── docs/                        # demo script, LinkedIn caption, screenshots
├── requirements.txt             # dashboard dependencies
├── reports/                     # CLI alert output (git-ignored)
└── .gitignore
```

---

## Installation

### CLI (standard library only)

```bash
git clone https://github.com/shohruhyuldashev/logsentry.git
cd logsentry
python3 logsentry.py                    # analyses bundled sample_auth.log
python3 -m unittest -v                  # run the full test suite
```

### Dashboard (Week 4)

The dashboard adds Streamlit, pandas and Altair. Use a virtual environment to
keep it separate from the standard-library CLI:

```bash
cd logsentry
python3 -m venv .venv
source .venv/bin/activate               # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
streamlit run dashboard.py
```

Open the printed URL (default `http://localhost:8501`), then upload a log or
select a bundled training sample.

---

## CLI usage

```bash
python3 logsentry.py /var/log/auth.log       # your own log (usually needs sudo)
python3 logsentry.py sample_auth.log --window-minutes 2 \
  --brute-force-threshold 5 --spray-threshold 8 \
  --distributed-threshold 8 --enumeration-threshold 4
```

### Week 2 demo — 5 failures in 2 minutes

```bash
python3 logsentry.py sample_auth.log --window-minutes 2 \
  --brute-force-threshold 5 --spray-threshold 8 \
  --distributed-threshold 8 --enumeration-threshold 4
```

```text
[CRITICAL] BRUTE_FORCE  ip=192.168.1.15 user=admin
  2025-01-15 14:15:10 | 5 signal(s) in 2 min — Repeated failures against one account from one source IP.
```

### Week 3 demo — Linux `auth.log` format, CSV + JSON alerts

```bash
python3 logsentry.py sample_syslog_auth.log --format syslog --year 2026 \
  --window-minutes 2 --brute-force-threshold 5 --enumeration-threshold 4 \
  --alerts-dir reports
```

### Supported input

| `--format` | Example line |
| --- | --- |
| `project` | `2025-01-15 10:23:45 sshd[1234]: Failed password for user alice from 192.168.1.15` |
| `syslog` | `Nov 29 10:14:01 demo-vm sshd[2201]: Failed password for root from 203.0.113.50 port 51101 ssh2` |
| `rfc3339` | `2026-11-29T10:14:01.123456+00:00 demo-vm sshd[2201]: Failed password for root from 203.0.113.50 port 51101 ssh2` |
| `auto` (default) | picks one of the above per line |

### Options

| Option | Meaning |
| --- | --- |
| `logfile` | Log file, `.gz` file, or `-` for stdin. Default: `sample_auth.log`. |
| `--format auto\|project\|syslog\|rfc3339` | Input parser (default `auto`). |
| `--year YEAR` | Year of the first line for syslog logs. |
| `--window-minutes N` | Sliding window for every detector (default 15). |
| `--brute-force-threshold N` (`--min-failures`) | Failures for one IP + user (default 8). |
| `--spray-threshold N` | Distinct users failed by one IP (default 6). |
| `--distributed-threshold N` | Distinct IPs failing one user (default 6). |
| `--enumeration-threshold N` | Invalid usernames tried by one IP (default 5). |
| `--compromise-threshold N` | Failures before a later success alert (default 3). |
| `--cooldown-minutes N` | Minimum time between repeat alerts for one profile (default: the window). |
| `--user NAME` | Limit the user table to this user (repeatable). |
| `--top-ips N` | Rows in the failed-IP ranking (default 5). |
| `--no-user-report`, `--no-ip-report`, `--no-alerts` | Hide a section. |
| `--color auto\|always\|never` | ANSI colours (`NO_COLOR` is honoured). |
| `--json` | Print the full report as JSON. |
| `--output FILE`, `--export-format json\|csv` | Save the full report. |
| `--alerts-dir DIR` | Write `alerts.csv` and `alerts.json`. |
| `--follow`, `--from-start`, `--poll-interval S` | Watch a file like `tail -f` and print alerts live. Handles rotation and truncation. |
| `--verbose` | Print every parsed and skipped line to stderr. |

> Breaking change from Week 2: the export format option is now `--export-format`;
> `--format` selects the input parser.

---

## Detection rules

| Rule | Severity | Trigger |
| --- | --- | --- |
| `BRUTE_FORCE` | CRITICAL | N failures from one IP against one account inside the window. |
| `PASSWORD_SPRAY` | HIGH | One IP fails against N different accounts. |
| `DISTRIBUTED_ATTACK` | HIGH | One account receives failures from N different IPs. |
| `USERNAME_ENUMERATION` | MEDIUM | One IP tries N different nonexistent usernames. |
| `SUCCESS_AFTER_FAILURES` | HIGH | A success follows repeated failures for the same IP + account. |

The same profile alerts again only after the cooldown, so a long attack gives one
alert per period instead of thousands. sshd writes two lines for one attempt on an
unknown account (`Invalid user X` and `Failed password for invalid user X`); they
are merged so the attempt is counted once.

---

## Dashboard usage

1. `streamlit run dashboard.py`
2. Upload a `.log`/`.txt`/`.gz` file, or choose a bundled training sample.
3. Adjust the sidebar (log format, syslog year, detection window, thresholds).
4. Review the KPIs, timeline, detection analytics, IP intelligence, user
   analytics and alerts explorer across the tabs.
5. Open the **Incident** tab to view and download the generated Markdown report.

The dashboard defaults are tuned so the bundled samples demonstrate every rule
(window 15 min, brute-force 5, spray 6, distributed 6, enumeration 5, compromise 3);
the engine's own CLI defaults are window 15 and brute-force 8.

### Sample logs

- **`sample_syslog_auth.log`** — a compact syslog sample that exercises all five
  detection rules (5 alerts). Recommended for the incident-summary walkthrough.
- **`sample_auth.log`** — a reproducible 1,000-line project-format sample
  (19 alerts under the demo defaults). Good for performance and stress checks.

---

## Incident report

`INCIDENT.md` is a static example generated for `sample_syslog_auth.log`. The
dashboard also generates a dataset-consistent incident summary on demand from
whatever file is currently loaded — including scope, a chronological timeline,
findings, impact, possible attack scenario, defensive recommendations, conclusion
and analytical limitations. It never invents events, timestamps, IPs or
compromise claims.

---

## Tests

```bash
python3 -m unittest -v
```

Runs **109 tests**:

- `test_logsentry.py` — parsing (all formats, hostile lines, year rollover),
  de-duplication, every detection rule, cooldown, memory sweeping and caps,
  exports, `--follow`, gzip/stdin, clean error messages.
- `test_dashboard.py` — Week 4 integration (sample scenarios, timeline dedup).
- `test_ip_classifier.py` — IPv4/IPv6 classification.
- `test_timeline.py` — aggregation and the analyzer event callback.
- `test_incident_report.py` — report consistency and safe escaping.
- `test_dashboard_data.py` — validation, exports and accounting invariant.

---

## Security & privacy

The dashboard is itself a security tool, so it treats uploads as untrusted:

- **Input** — size, encoding, binary and gzip-bomb checks; no execution of content.
- **Output** — CSV formula-injection neutralisation, terminal/control-character
  stripping, no HTML rendering of raw log content.
- **Privacy** — uploaded content is processed in memory only, never written to
  disk by the dashboard, and never sent to any external service. Streamlit's cache
  is keyed by content hash and is local to the process.

---

## Limitations

- Log-based indicators **do not prove compromise**; a successful login after
  failures is an event to investigate, not a confirmed breach.
- No geolocation, ASN, reputation or threat-intelligence enrichment is used; IP
  classification describes address type only, never intent.
- Findings depend on the available logs and the configured thresholds.
- The dashboard is a single-user, local prototype — not a multi-tenant SIEM.

---

## Future improvements

- Live `--follow` mode in the dashboard (streaming tail).
- Optional geo/ASN enrichment behind an explicit opt-in data source.
- Scheduled scans and alerting integrations (email, webhooks, Slack).
- Authentication and per-user workspaces.
- Rule tuning profiles and a machine-learning anomaly baseline.
