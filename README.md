# LogSentry — SSH Authentication Log Analyzer & Security Monitoring Dashboard

LogSentry is a self-hosted tool that reads Linux SSH authentication logs, turns
them into structured security intelligence, and detects credential-based attacks
with sliding time windows. It ships as a fast, standard-library-only **CLI** and
an interactive **Streamlit dashboard** — both driven by the same detection
engine.

---


## Overview

Exposed Linux hosts routinely receive hundreds of automated SSH login probes a
day, logged to `/var/log/auth.log` and its rotated `.gz` archives. Reading that
log by hand is slow and error-prone. LogSentry addresses this by:

- **Parsing** real-world SSH log formats and tolerating malformed or hostile lines.
- **Detecting** brute force, password spraying, distributed attacks, username
  enumeration, and success-after-failures sequences.
- **Reporting** the result as readable analytics — summary statistics, timelines,
  per-IP and per-user tables, and a downloadable incident summary.

Both interfaces share one analysis pipeline, so the numbers on screen always
agree with the command-line output.

---

## Key Features

### Log Processing
- SSH authentication log parsing (OpenSSH `sshd` and `sshd-session`).
- Project, syslog and RFC3339 formats, with automatic per-line detection.
- IPv4 and IPv6 normalization (IPv4-mapped IPv6 collapses to IPv4).
- Invalid-user duplicate filtering (sshd logs two lines per unknown account).
- `.gz` and stdin input, plus `--follow` continuous monitoring.
- Robust handling of malformed, oversized and hostile lines.

### Threat Detection
- **Brute force** — repeated failures against one account from one source.
- **Password spray** — one source failing against many accounts.
- **Distributed attack** — one account failing from many sources.
- **Username enumeration** — one source probing many nonexistent usernames.
- **Success after failures** — a login succeeding after repeated failures.

### Security Analytics
- Authentication statistics and an accounting invariant check.
- Failed-vs-successful login timeline with switchable time aggregation.
- Source-IP intelligence with accurate address classification.
- Per-user analytics (attempts, success rate, unique IPs).
- Alert severity and per-rule distribution.
- Evidence-based attack-pattern insights.

### Reporting
- CSV and JSON alert/report exports.
- Spreadsheet formula-injection protection on CSV output.
- Dynamic incident summary with defensive recommendations.
- Terminal-safe output (control characters and bidi overrides neutralized).

### Dashboard
- Interactive Streamlit interface with a dark, analyst-focused theme.
- Upload validation (size, encoding, binary, gzip and decompression-bomb checks).
- Configurable detection window and thresholds.
- Interactive Altair visualizations with tooltips.
- Investigation filters and per-IP / per-user drill-down.
- Bundled synthetic training samples for one-click exploration.

---

## Screenshots

The following screenshots are from the live dashboard analyzing the bundled
`sample_syslog_auth.log` training sample.

**Dashboard overview**

![Dashboard overview](docs/screenshots/dashboard-overview.png)

**Authentication activity timeline**

![Authentication timeline](docs/screenshots/authentication-timeline.png)

**Attack detection analytics**

![Detection analytics — rules and severity](docs/screenshots/detection-analytics-part1.png)

![Detection analytics — alert distribution](docs/screenshots/detection-analytics-part2.png)

**Flagged source IP intelligence**

![IP intelligence](docs/screenshots/ip-intelligence.png)

**User authentication analytics**

![User analytics](docs/screenshots/user-analytics.png)

**Security alerts explorer**

![Security alerts](docs/screenshots/security-alerts.png)

**Incident summary**

![Incident summary](docs/screenshots/incident-summary.png)

---

## Architecture

LogSentry processes every line through a single streaming pipeline:

```text
SSH Authentication Logs (.log / .gz / stdin)
            │
            ▼
     Input Validation (size, encoding, gzip)
            │
            ▼
     Log Parser (project / syslog / RFC3339)
            │
            ▼
     Timestamp Normalization + order guard
            │
            ▼
     Duplicate Filtering (Invalid-user pairs)
            │
            ▼
     Statistics Collection (per-user / per-IP)
            │
            ▼
     Detection Engine (sliding windows)
            │
            ▼
     Security Alerts (CSV / JSON)
            │
            ▼
     Analytics & Reporting (CLI tables / dashboard)
```

The CLI (`logsentry.py`) and the Streamlit dashboard reuse the **same**
`Analyzer` class. The dashboard runs one analysis pass and collects the accepted
events through an observer callback, so the KPIs, timeline, alert table and
incident summary all derive from a single source of truth rather than a second
parser. The engine is amortized O(1) per event and bounded-memory, which makes
`--follow` safe to run for days.

---

## Detection Rules

| Rule | Severity | Trigger |
| --- | --- | --- |
| `BRUTE_FORCE` | CRITICAL | N failures from one IP against one account inside the window. |
| `PASSWORD_SPRAY` | HIGH | One IP fails against N different accounts. |
| `DISTRIBUTED_ATTACK` | HIGH | One account receives failures from N different IPs. |
| `USERNAME_ENUMERATION` | MEDIUM | One IP tries N different nonexistent usernames. |
| `SUCCESS_AFTER_FAILURES` | HIGH | A success follows repeated failures for the same IP + account. |

The same profile alerts again only after a cooldown, so a long attack yields one
alert per period instead of thousands. sshd writes two lines for one attempt on
an unknown account (`Invalid user X` and `Failed password for invalid user X`);
LogSentry merges them so the attempt is counted once.

---

## Installation

### CLI (standard library only)

The CLI requires Python 3.8+ and has **no third-party dependencies**.

```bash
git clone https://github.com/shohruhyuldashev/logsentry.git
cd logsentry
python3 logsentry.py            # analyzes the bundled sample_auth.log
```

### Dashboard

The dashboard adds Streamlit, pandas and Altair. Install them in a virtual
environment to keep them separate from the dependency-free CLI:

```bash
cd logsentry
python3 -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
streamlit run dashboard.py
```

Open the printed URL (default `http://localhost:8501`).

---

## CLI Usage

```bash
# Default analysis of the bundled sample
python3 logsentry.py

# Analyze a syslog-format log (auth.log has no year in its timestamps)
python3 logsentry.py sample_syslog_auth.log --format syslog --year 2026

# Tune detection thresholds
python3 logsentry.py sample_auth.log --window-minutes 2 \
  --brute-force-threshold 5 --spray-threshold 8 \
  --distributed-threshold 8 --enumeration-threshold 4

# Machine-readable JSON output
python3 logsentry.py sample_syslog_auth.log --format syslog --year 2026 --json

# Export the full report as CSV (format inferred from the extension)
python3 logsentry.py sample_syslog_auth.log --format syslog --year 2026 \
  --output report.csv

# Write timestamped alert CSV + JSON into a directory
python3 logsentry.py sample_syslog_auth.log --format syslog --year 2026 \
  --alerts-dir reports

# Analyze a gzip-rotated log (or stream one through stdin)
python3 logsentry.py /var/log/auth.log.2.gz
zcat /var/log/auth.log.2.gz | python3 logsentry.py -

# Follow a log continuously (like tail -f) and print alerts live
python3 logsentry.py /var/log/auth.log --follow
```

### Supported input formats

| `--format` | Example line |
| --- | --- |
| `project` | `2025-01-15 10:23:45 sshd[1234]: Failed password for user alice from 192.168.1.15` |
| `syslog` | `Nov 29 10:14:01 demo-vm sshd[2201]: Failed password for root from 203.0.113.50 port 51101 ssh2` |
| `rfc3339` | `2026-11-29T10:14:01.123456+00:00 demo-vm sshd[2201]: Failed password for root from 203.0.113.50 port 51101 ssh2` |
| `auto` (default) | detects one of the above per line |

### Key options

| Option | Meaning |
| --- | --- |
| `logfile` | Log file, `.gz` file, or `-` for stdin (default: `sample_auth.log`). |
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
| `--json` | Print the full report as JSON. |
| `--output FILE`, `--export-format json\|csv` | Save the full report. |
| `--alerts-dir DIR` | Write `alerts.csv` and `alerts.json`. |
| `--follow`, `--from-start`, `--poll-interval S` | Watch a file like `tail -f` and print alerts live. |
| `--verbose` | Print every parsed and skipped line to stderr. |

---

## Dashboard Usage

1. `streamlit run dashboard.py`
2. Upload a `.log` / `.txt` / `.gz` file, or select a bundled synthetic sample.
3. Adjust the sidebar: log format, syslog year, detection window and thresholds.
4. Review the KPIs, then step through the tabs — Activity, Detection, IP
   Intelligence, Users, Alerts and Incident.
5. Export filtered/all alerts as CSV or JSON, and download the incident summary
   as Markdown.

The dashboard defaults (15-minute window, brute-force threshold of 5) are tuned
so the bundled samples demonstrate every detection rule; the CLI defaults are a
15-minute window and a brute-force threshold of 8.

---

## Sample Data

Two synthetic training datasets are bundled:

- **`sample_syslog_auth.log`** — a compact syslog sample that exercises all five
  detection rules. Recommended for a first walkthrough.
- **`sample_auth.log`** — a reproducible 1,000-line project-format sample, useful
  for stress and performance checks.

Both use fictional usernames and documentation/private IP ranges only. They are
**training data**, not records of real attacks, and are regenerated by
`generate_sample_log.py`.

---

## Testing

```bash
python -m unittest -v
```

This runs the engine regression suite and the dashboard tests, covering parsing
(all formats, hostile lines, year rollover), de-duplication, every detection
rule, cooldown, memory sweeping and caps, exports, `--follow`, gzip/stdin, clean
error messages, IP classification, timeline aggregation, upload validation and
incident-report consistency.

---

## Security and Privacy

LogSentry treats log input as untrusted:

- **Input validation** — file size, encoding, binary detection, corrupt-gzip and
  decompression-bomb protection; uploaded content is never executed.
- **Resource limits** — bounded detector memory and a hard upload cap.
- **Output safety** — CSV cells are protected against spreadsheet formula
  injection, and terminal control characters are neutralized.
- **Local processing** — the dashboard processes uploads in memory and never
  writes them to disk or sends them to any external service.

---

## Limitations

- Detection is **evidence-based**: an alert is an observed pattern, not proof of
  compromise. A successful login after failures is an event to investigate, not a
  confirmed breach.
- IP classification describes an address's type (private, documentation, public,
  loopback, …) only — it is **not** geolocation, reputation or threat
  intelligence.
- Real-world effectiveness depends on log completeness, correct time
  synchronization and appropriately tuned thresholds.
- LogSentry is a local monitoring prototype, not a multi-tenant enterprise SIEM.

---

## Ethical Use

Analyze only logs you own or are explicitly authorized to review. Do not commit
real usernames, hostnames, public IP addresses, tokens or other personal data —
replace identifying information with synthetic values (for example, the
documentation ranges `203.0.113.0/24` and `198.51.100.0/24`) before sharing logs
or findings.

---

## Project Structure

```
logsentry/
├── logsentry.py                 # streaming detection engine (stdlib only)
├── dashboard.py                 # Streamlit dashboard
├── dashboard_components/        # dashboard UI sections
├── dashboard_utils/             # pure logic (IP class, timeline, report, …)
├── test_logsentry.py            # engine regression tests
├── test_dashboard.py            # dashboard integration tests
├── test_ip_classifier.py        # IP classification tests
├── test_timeline.py             # timeline + event-callback tests
├── test_incident_report.py      # incident-report tests
├── test_dashboard_data.py       # validation / export / accounting tests
├── generate_sample_log.py       # reproducible sample generator
├── sample_auth.log              # 1,000-line synthetic sample
├── sample_syslog_auth.log       # 5-scenario synthetic sample
├── INCIDENT.md                  # example incident report
├── docs/screenshots/            # dashboard screenshots
├── requirements.txt             # dashboard dependencies
└── .gitignore
```
