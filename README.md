# LogSentry — SSH Login Log Analyzer

LogSentry reads SSH authentication logs, summarises login activity and detects
attacks with sliding time windows. It is a single Python file that uses only the
standard library (Python 3.8+). Built for the **SkillMe Cybersecurity Virtual
Internship** (Week 2: repeated failed logins, Week 3: real log formats and alert
reports).

> **Ethical use:** analyse only logs you own or are explicitly authorised to
> review. The included samples contain fictional accounts and documentation or
> private IP addresses only.

## Quick start

```bash
python3 logsentry.py                       # analyses the bundled sample_auth.log
python3 logsentry.py /var/log/auth.log     # your own log (usually needs sudo)
python3 -m unittest -v                     # run the test suite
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

This prints the summary tables and writes `reports/alerts.csv` and
`reports/alerts.json` with the columns
`time, ip, user, count, rule, severity, window_minutes, detail`.

## Supported input

| `--format` | Example line |
| --- | --- |
| `project` | `2025-01-15 10:23:45 sshd[1234]: Failed password for user alice from 192.168.1.15` |
| `syslog` | `Nov 29 10:14:01 demo-vm sshd[2201]: Failed password for root from 203.0.113.50 port 51101 ssh2` |
| `rfc3339` | `2026-11-29T10:14:01.123456+00:00 demo-vm sshd[2201]: Failed password for root from 203.0.113.50 port 51101 ssh2` |
| `auto` (default) | picks one of the above per line |

Also handled: `sshd-session` (OpenSSH 9.8+), password / publickey /
keyboard-interactive / hostbased / gssapi methods, IPv4 and IPv6 (canonicalised;
IPv4-mapped IPv6 counts as the same host), `Invalid user` lines, `.gz` rotated
logs, and `-` for stdin (`zcat auth.log.2.gz | python3 logsentry.py -`).

Syslog timestamps have no year. LogSentry assumes the log is not from the future,
moves to the next year when the month wraps (Dec → Jan) and tolerates a late
line from before the wrap. Use `--year` to set the year of the first line
explicitly.

## Options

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
| `--follow`, `--from-start`, `--poll-interval S` | Watch a file like `tail -f` and print alerts live. Handles rotation and truncation. Use `--json` for one JSON alert per line. |
| `--verbose` | Print every parsed and skipped line to stderr. |

> Breaking change from Week 2: the export format option is now
> `--export-format`; `--format` selects the input parser.

## Detection rules

| Rule | Severity | Trigger |
| --- | --- | --- |
| `BRUTE_FORCE` | CRITICAL | N failures from one IP against one account inside the window. |
| `PASSWORD_SPRAY` | HIGH | One IP fails against N different accounts. |
| `DISTRIBUTED_ATTACK` | HIGH | One account receives failures from N different IPs. |
| `USERNAME_ENUMERATION` | MEDIUM | One IP tries N different nonexistent usernames. |
| `SUCCESS_AFTER_FAILURES` | HIGH | A success follows repeated failures for the same IP + account. |

The same profile alerts again only after the cooldown, so a long attack gives
one alert per period instead of thousands. `count` is the number of signals seen
in the window; for the two per-pair rules it is capped at the larger of the
brute-force and compromise thresholds.

sshd writes two lines for one attempt on an unknown account (`Invalid user X`
and `Failed password for invalid user X`). They are merged so the attempt is
counted once.

## How it works (performance)

Every line goes through one streaming pipeline:
`parse → order guard → duplicate filter → statistics → detector`.

* **Amortized O(1) per event, O(n) in total.** Nothing is sorted and no old
  event is rescanned; reading n lines is already Ω(n), so this is optimal.
* **Brute force / success-after-failures** use `deque(maxlen=threshold)`: the
  N-th most recent failure sits at a fixed index, so "N failures inside the
  window" is a single subtraction. Memory is O(threshold) per key.
* **Spray / distributed / enumeration** keep a queue plus a distinct-count dict
  per key; each event enters and leaves its queue once.
* **Bounded memory.** Idle keys are swept once per window, every per-IP and
  per-user dictionary is capped (100,000 keys), and `--follow` can run for days.
* **Robust to bad input.** Out-of-order lines are clamped (and counted),
  lines over 4 KB and binary files are rejected, and parsing is anchored so a
  username cannot forge a `from <ip>` clause.
* **Safe output.** Terminal escape sequences and bidi characters in usernames
  are neutralised, and CSV cells starting with `= + - @` are prefixed so
  spreadsheets do not execute them.

Measured on 1,000,000 syslog lines: about 11 s and 39 MB peak for a realistic
log (a few thousand IPs); about 25 s and 250 MB for a worst case where nearly
every IP and username is new.

## Privacy

Replace real usernames, hostnames and IP addresses with fake ones before
committing any log taken from your own machine. Use documentation ranges such as
`203.0.113.0/24` and `198.51.100.0/24`.

## Tests

`python3 -m unittest -v` runs 55 tests covering parsing (all formats, hostile
lines, year rollover), de-duplication, every detection rule, cooldown, memory
sweeping and caps, exports, `--follow`, gzip/stdin, and clean error messages.