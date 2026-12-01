#!/usr/bin/env python3
"""LogSentry: streaming SSH authentication-log analyzer.

Analyse only logs you own or are explicitly authorised to review.

Design goals
------------
* **Single pass, streaming.**  Lines are parsed, de-duplicated, counted and
  checked by the detectors one at a time.  Nothing is sorted and no earlier
  event is ever rescanned, so every event costs amortized O(1) time.  Total
  work is O(n) for n lines, which is the lower bound for reading n lines.
* **Bounded memory.**  Detector state only holds events that are still inside
  the sliding window, idle keys are swept, and every attacker-controlled
  dictionary (usernames, IPs) is capped.  Memory therefore does not grow with
  the size of the log, which also makes ``--follow`` safe to run for days.
* **Hostile input is expected.**  Log lines are attacker-influenced.  Lines are
  matched with anchored regexes (no username can smuggle in a fake ``from``
  clause), output is stripped of terminal control characters, and CSV cells
  are protected against spreadsheet formula injection.

Standard library only (Python 3.8+).
"""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import ipaddress
import json
import os
import re
import sys
import time
from collections import OrderedDict, deque
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path
from typing import (
    Any, Callable, ContextManager, Deque, Dict, Iterable, Iterator, List,
    NamedTuple, Optional, Set, Tuple,
)

__version__ = "3.0.0"

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

LOG_FORMATS = ("auto", "project", "syslog", "rfc3339")

MAX_LINE_LENGTH = 4096          # longer lines are skipped (binary junk, attacks)
MAX_USERNAME_LENGTH = 128       # usernames are attacker controlled
MAX_TRACKED_KEYS = 100_000      # cap for every per-IP / per-user dictionary
MAX_SET_SIZE = 5_000            # cap for per-key distinct sets in the reports
DUPLICATE_GAP_SECONDS = 5       # window for merging sshd's two invalid-user lines
PREVIEW_LINES = 5

RULES: Dict[str, Tuple[str, str]] = {
    "BRUTE_FORCE": (
        "CRITICAL", "Repeated failures against one account from one source IP."),
    "PASSWORD_SPRAY": (
        "HIGH", "One source IP failed against many different accounts."),
    "DISTRIBUTED_ATTACK": (
        "HIGH", "One account received failures from many different source IPs."),
    "USERNAME_ENUMERATION": (
        "MEDIUM", "One source IP attempted many nonexistent usernames."),
    "SUCCESS_AFTER_FAILURES": (
        "HIGH", "Successful login followed repeated failures for the same "
                "account and source IP."),
}

# --------------------------------------------------------------------------- #
# Data types
# --------------------------------------------------------------------------- #


class Event(NamedTuple):
    """One parsed SSH authentication event."""

    ts: int            # seconds on a monotonic-comparable scale (UTC-like)
    timestamp: str     # timestamp exactly as written in the log
    host: str
    user: str
    ip: str            # normalised (compressed IPv6, IPv4-mapped -> IPv4)
    status: str        # "SUCCESS" or "FAILED"
    method: str        # password, publickey, ... or "unknown"
    kind: str          # "login" or "invalid_user"
    notice: bool = False   # True for sshd's "Invalid user X from IP" line


@dataclass(frozen=True)
class Alert:
    """One detection result.

    ``ts`` holds the event's comparable seconds for correct chronological
    sorting by UIs; it is intentionally omitted from :meth:`as_dict` so the
    CLI's CSV/JSON export stays unchanged.
    """

    rule: str
    severity: str
    timestamp: str
    ip: str
    user: str
    count: int
    window_minutes: int
    detail: str
    ts: int = 0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "time": self.timestamp, "ip": self.ip, "user": self.user,
            "count": self.count, "rule": self.rule, "severity": self.severity,
            "window_minutes": self.window_minutes, "detail": self.detail,
        }


@dataclass(frozen=True)
class Thresholds:
    """Detection settings.  All values must be positive."""

    window_minutes: int = 15
    brute_force: int = 8
    spray: int = 6
    distributed: int = 6
    enumeration: int = 5
    compromise: int = 3
    cooldown_minutes: Optional[int] = None   # default: same as the window

    def __post_init__(self) -> None:
        for name in ("window_minutes", "brute_force", "spray", "distributed",
                     "enumeration", "compromise"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be at least 1")
        if self.cooldown_minutes is not None and self.cooldown_minutes < 1:
            raise ValueError("cooldown_minutes must be at least 1")

    @property
    def window_seconds(self) -> int:
        return self.window_minutes * 60

    @property
    def cooldown_seconds(self) -> int:
        return (self.cooldown_minutes or self.window_minutes) * 60


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

_PROJECT_TS = re.compile(
    r"^(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2}) "
    r"(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})(?:[.,]\d+)?\s+(?P<rest>.+)$"
)
_RFC3339_TS = re.compile(
    r"^(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})T"
    r"(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})(?:[.,]\d+)?"
    r"(?P<tz>Z|[+-]\d{2}(?::?\d{2})?)?\s+(?P<rest>.+)$"
)
_SYSLOG_TS = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s{1,2}(?P<d>\d{1,2}) "
    r"(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})\s+(?P<rest>.+)$"
)
_TIMESTAMP_PATTERNS = {
    "project": _PROJECT_TS, "rfc3339": _RFC3339_TS, "syslog": _SYSLOG_TS,
}
_MONTHS = {
    name: number for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)
}

# OpenSSH 9.8+ logs from "sshd-session"; older versions use "sshd".
_SSHD = re.compile(
    r"^(?:(?P<host>\S+)\s+)?sshd(?:-session)?(?:\[\d+\])?:\s*(?P<event>.+)$"
)
_METHODS = (
    r"password|publickey|keyboard-interactive(?:/pam)?|hostbased|"
    r"gssapi-with-mic|gssapi-keyex|none"
)
# Fully anchored: after the IP only an optional port, protocol and key
# fingerprint may follow.  A username such as "x from 10.0.0.1" therefore
# cannot forge the source address; such a line is skipped, not misread.
_LOGIN = re.compile(
    rf"^(?P<result>Accepted|Failed)\s+(?P<method>{_METHODS})\s+for\s+"
    r"(?P<qualifier>invalid\s+user\s+|user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)(?:\s+port\s+\d+)?(?:\s+ssh\d)?(?::\s.*)?\s*$",
    re.IGNORECASE,
)
_INVALID_USER = re.compile(
    r"^Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
    r"(?:\s+port\s+\d+)?\s*$",
    re.IGNORECASE,
)


@lru_cache(maxsize=8192)
def normalize_ip(text: str) -> Optional[str]:
    """Return a canonical IP string, or ``None`` if *text* is not an address.

    Canonical form means one string per address (compressed IPv6, IPv4-mapped
    IPv6 shown as IPv4), so the same host can never be counted twice.  Results
    are cached, which keeps the per-event cost constant.
    """
    candidate = text.strip("[]").split("%", 1)[0]    # drop IPv6 zone id
    octets = candidate.split(".")
    if (len(octets) == 4 and all(
            o.isascii() and o.isdigit() and len(o) <= 3 and int(o) <= 255
            and (o == "0" or o[0] != "0") for o in octets)):
        return candidate                              # fast path: plain IPv4
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.compressed


def valid_ip(address: str) -> bool:
    """Return whether *address* is a syntactically valid IPv4/IPv6 address."""
    return normalize_ip(address) is not None


def _to_seconds(year: int, month: int, day: int,
                hour: int, minute: int, second: int) -> Optional[int]:
    """Convert calendar fields to comparable seconds; ``None`` if impossible."""
    try:
        ordinal = date(year, month, day).toordinal()
    except ValueError:
        return None
    if hour > 23 or minute > 59:
        return None
    return ordinal * 86_400 + hour * 3_600 + minute * 60 + second


def _tz_offset_seconds(tz: Optional[str]) -> int:
    if not tz or tz == "Z":
        return 0
    digits = tz[1:].replace(":", "")
    offset = int(digits[:2]) * 3_600 + int(digits[2:4] or 0) * 60
    return -offset if tz[0] == "-" else offset


class SyslogClock:
    """Resolve the missing year of syslog timestamps.

    Syslog lines look like ``Nov 29 10:14:01`` and carry no year.  The clock

    * uses ``year`` for the first line if given, otherwise assumes the log is
      not from the future (a month later than today belongs to last year);
    * moves to the next year when the month wraps around (Dec -> Jan);
    * treats a late straggler from before the wrap (Dec after Jan) as the
      previous year, so one out-of-order line cannot jump a year ahead.
    """

    def __init__(self, year: Optional[int] = None,
                 today: Optional[date] = None) -> None:
        self._explicit_year = year
        self._today = today or date.today()
        self._base: Optional[int] = None
        self._last_month: Optional[int] = None

    def candidate(self, month: int) -> Tuple[int, int, bool]:
        """Return (year for this line, new base year, whether to advance)."""
        if self._base is None:
            if self._explicit_year is not None:
                base = self._explicit_year
            else:
                base = self._today.year - (1 if month > self._today.month else 0)
            return base, base, True
        assert self._last_month is not None
        delta = month - self._last_month
        if delta < -6:                      # Dec -> Jan: a new year began
            return self._base + 1, self._base + 1, True
        if delta > 6:                       # Jan -> Dec: late straggler
            return self._base - 1, self._base, False
        return self._base, self._base, True

    def commit(self, month: int, base: int, advance: bool) -> None:
        self._base = base
        if advance:
            self._last_month = month


class LogParser:
    """Turn raw log lines into :class:`Event` objects (or ``None``)."""

    def __init__(self, log_format: str = "auto", year: Optional[int] = None,
                 today: Optional[date] = None) -> None:
        if log_format not in LOG_FORMATS:
            raise ValueError(f"unknown log format: {log_format}")
        self._format = log_format
        self._clock = SyslogClock(year, today)

    def _detect(self, text: str) -> str:
        if self._format != "auto":
            return self._format
        if text[0].isdigit():
            return "rfc3339" if text[10:11] == "T" else "project"
        return "syslog"

    def parse(self, line: str) -> Optional[Event]:
        """Parse one line; return ``None`` for anything unsupported."""
        if len(line) > MAX_LINE_LENGTH:
            return None
        text = line.strip()
        if not text:
            return None
        fmt = self._detect(text)
        stamp = _TIMESTAMP_PATTERNS[fmt].match(text)
        if stamp is None:
            return None
        message = _SSHD.match(stamp["rest"])
        if message is None:
            return None
        fields = self._parse_event(message["event"])
        if fields is None:
            return None
        # The timestamp is resolved last so that rejected lines never move
        # the syslog clock.
        seconds = self._seconds(fmt, stamp)
        if seconds is None:
            return None
        status, method, kind, notice, user, ip = fields
        return Event(
            ts=seconds, timestamp=text[:stamp.start("rest")].strip(),
            host=message["host"] or "-", user=user[:MAX_USERNAME_LENGTH],
            ip=ip, status=status, method=method, kind=kind, notice=notice,
        )

    @staticmethod
    def _parse_event(event: str) -> Optional[Tuple[str, str, str, bool, str, str]]:
        match = _LOGIN.match(event)
        if match:
            ip = normalize_ip(match["ip"])
            if ip is None:
                return None
            qualifier = (match["qualifier"] or "").lower()
            kind = "invalid_user" if qualifier.startswith("invalid") else "login"
            status = "SUCCESS" if match["result"].lower() == "accepted" else "FAILED"
            return status, match["method"].lower(), kind, False, match["user"], ip
        match = _INVALID_USER.match(event)
        if match:
            ip = normalize_ip(match["ip"])
            if ip is None:
                return None
            return "FAILED", "unknown", "invalid_user", True, match["user"], ip
        return None

    def _seconds(self, fmt: str, stamp: "re.Match[str]") -> Optional[int]:
        hour, minute = int(stamp["h"]), int(stamp["mi"])
        second = min(int(stamp["s"]), 59)           # tolerate leap second 60
        if fmt == "syslog":
            month = _MONTHS.get(stamp["mon"])
            if month is None:
                return None
            year, base, advance = self._clock.candidate(month)
            seconds = _to_seconds(year, month, int(stamp["d"]), hour, minute, second)
            if seconds is None:
                return None
            self._clock.commit(month, base, advance)
            return seconds
        seconds = _to_seconds(int(stamp["y"]), int(stamp["mo"]), int(stamp["d"]),
                              hour, minute, second)
        if seconds is None:
            return None
        if fmt == "rfc3339":
            seconds -= _tz_offset_seconds(stamp["tz"])
        return seconds


def parse_line(line: str, log_format: str = "auto", year: Optional[int] = None,
               today: Optional[date] = None) -> Optional[Event]:
    """Parse a single line with a fresh parser (convenience for tests)."""
    return LogParser(log_format, year, today).parse(line)


# --------------------------------------------------------------------------- #
# Duplicate suppression
# --------------------------------------------------------------------------- #


class DuplicateFilter:
    """Count one nonexistent-user attempt once.

    For an unknown account sshd writes ``Invalid user X from IP`` and then
    ``Failed password for invalid user X from IP``.  The first line is counted
    immediately (so an attempt that never reaches the password stage is not
    lost) and remembers (ip, user) for a few seconds; the matching follow-up
    line is suppressed.  Further password attempts on the same connection are
    separate failures and are kept.  Amortized O(1) per event.
    """

    def __init__(self, gap_seconds: int = DUPLICATE_GAP_SECONDS) -> None:
        self._gap = gap_seconds
        self._pending: "OrderedDict[Tuple[str, str], int]" = OrderedDict()

    def accept(self, event: Event) -> bool:
        """Return ``True`` if *event* should be counted."""
        now = event.ts
        pending = self._pending
        while pending and now - next(iter(pending.values())) > self._gap:
            pending.popitem(last=False)
        key = (event.ip, event.user)
        if event.notice:
            pending[key] = now
            pending.move_to_end(key)
            return True
        if event.kind == "invalid_user" and event.status == "FAILED" and key in pending:
            del pending[key]
            return False
        return True


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #


class DistinctWindow:
    """Distinct values per key inside a sliding time window.

    ``add`` returns how many distinct values the key saw in the last
    ``seconds``.  Each event enters and leaves its queue exactly once and the
    distinct count is maintained incrementally, so ``add`` is amortized O(1).
    """

    def __init__(self, seconds: int) -> None:
        self._seconds = seconds
        self._state: Dict[str, Tuple[Deque[Tuple[int, str]], Dict[str, int]]] = {}
        self.untracked = 0

    def add(self, key: str, value: str, now: int) -> int:
        entry = self._state.get(key)
        if entry is None:
            if len(self._state) >= MAX_TRACKED_KEYS:
                self.untracked += 1
                return 0
            entry = self._state[key] = (deque(), {})
        queue, counts = entry
        self._expire(queue, counts, now)
        queue.append((now, value))
        counts[value] = counts.get(value, 0) + 1
        return len(counts)

    def _expire(self, queue: Deque[Tuple[int, str]], counts: Dict[str, int], now: int) -> None:
        while queue and now - queue[0][0] > self._seconds:
            _, old = queue.popleft()
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]

    def sweep(self, now: int) -> None:
        """Drop keys that have been idle for longer than the window."""
        for key in list(self._state):
            queue, counts = self._state[key]
            self._expire(queue, counts, now)
            if not queue:
                del self._state[key]

    def __len__(self) -> int:
        return len(self._state)


class Detector:
    """Streaming attack detector.  Feed events in chronological order.

    * Per-(ip, user) failures use a ``deque(maxlen=depth)``: the threshold-th
      most recent failure is at a fixed index, so checking "N failures inside
      the window" is one subtraction, with O(threshold) memory per key.
    * Distinct-value rules use :class:`DistinctWindow`.
    * Repeated alerts for the same profile are throttled by a cooldown, so a
      long attack yields one alert per cooldown period instead of thousands.
    * Idle keys are swept once per window, which is amortized O(1) per event.
    """

    def __init__(self, thresholds: Thresholds) -> None:
        self._t = thresholds
        self._window = thresholds.window_seconds
        self._cooldown = thresholds.cooldown_seconds
        self._depth = max(thresholds.brute_force, thresholds.compromise)
        self._pair_failures: Dict[Tuple[str, str], Deque[int]] = {}
        self._users_per_ip = DistinctWindow(self._window)
        self._ips_per_user = DistinctWindow(self._window)
        self._invalid_per_ip = DistinctWindow(self._window)
        self._last_alert: Dict[Tuple[str, str, str], int] = {}
        self._next_sweep: Optional[int] = None
        self._untracked_pairs = 0

    @property
    def untracked(self) -> int:
        """Events whose key was not tracked because a cap was reached."""
        return (self._untracked_pairs + self._users_per_ip.untracked
                + self._ips_per_user.untracked + self._invalid_per_ip.untracked)

    def tracked_keys(self) -> int:
        """Number of live state keys (used by tests and diagnostics)."""
        return (len(self._pair_failures) + len(self._users_per_ip)
                + len(self._ips_per_user) + len(self._invalid_per_ip)
                + len(self._last_alert))

    def feed(self, event: Event) -> List[Alert]:
        now = event.ts
        if self._next_sweep is None:
            self._next_sweep = now + self._window
        elif now >= self._next_sweep:
            self._sweep(now)
            self._next_sweep = now + self._window

        alerts: List[Alert] = []
        pair = (event.ip, event.user)

        if event.status == "SUCCESS":
            failures = self._pair_failures.pop(pair, None)
            if failures:
                recent = self._recent(failures, now)
                if recent >= self._t.compromise:
                    self._emit("SUCCESS_AFTER_FAILURES", event, event.ip,
                               event.user, recent, alerts)
            return alerts

        failures = self._pair_failures.get(pair)
        if failures is None:
            if len(self._pair_failures) >= MAX_TRACKED_KEYS:
                self._untracked_pairs += 1
            else:
                failures = self._pair_failures[pair] = deque(maxlen=self._depth)
        if failures is not None:
            failures.append(now)
            need = self._t.brute_force
            if len(failures) >= need and now - failures[-need] <= self._window:
                self._emit("BRUTE_FORCE", event, event.ip, event.user,
                           self._recent(failures, now), alerts)

        users = self._users_per_ip.add(event.ip, event.user, now)
        if users >= self._t.spray:
            self._emit("PASSWORD_SPRAY", event, event.ip, "*", users, alerts)

        ips = self._ips_per_user.add(event.user, event.ip, now)
        if ips >= self._t.distributed:
            self._emit("DISTRIBUTED_ATTACK", event, "*", event.user, ips, alerts)

        if event.kind == "invalid_user":
            names = self._invalid_per_ip.add(event.ip, event.user, now)
            if names >= self._t.enumeration:
                self._emit("USERNAME_ENUMERATION", event, event.ip, "*", names, alerts)
        return alerts

    def _recent(self, failures: Deque[int], now: int) -> int:
        return sum(1 for moment in failures if now - moment <= self._window)

    def _emit(self, rule: str, event: Event, ip: str, user: str,
              count: int, out: List[Alert]) -> None:
        key = (rule, ip, user)
        last = self._last_alert.get(key)
        if last is not None and event.ts - last < self._cooldown:
            return
        self._last_alert[key] = event.ts
        severity, detail = RULES[rule]
        out.append(Alert(rule, severity, event.timestamp, ip, user, count,
                         self._t.window_minutes, detail, event.ts))

    def _sweep(self, now: int) -> None:
        for pair in [p for p, q in self._pair_failures.items()
                     if not q or now - q[-1] > self._window]:
            del self._pair_failures[pair]
        self._users_per_ip.sweep(now)
        self._ips_per_user.sweep(now)
        self._invalid_per_ip.sweep(now)
        for key in [k for k, moment in self._last_alert.items()
                    if now - moment >= self._cooldown]:
            del self._last_alert[key]


def detect_anomalies(events: Iterable[Event],
                     thresholds: Optional[Thresholds] = None) -> List[Alert]:
    """Run the detector over *events* (chronological) and return all alerts."""
    detector = Detector(thresholds or Thresholds())
    alerts: List[Alert] = []
    for event in events:
        alerts.extend(detector.feed(event))
    return alerts


# --------------------------------------------------------------------------- #
# Statistics
# --------------------------------------------------------------------------- #


class _UserStat:
    __slots__ = ("total", "ok", "fail", "ips", "first", "last")

    def __init__(self, first: str) -> None:
        self.total = self.ok = self.fail = 0
        self.ips: Set[str] = set()
        self.first = self.last = first


class _IpStat:
    __slots__ = ("failed", "users", "first", "last")

    def __init__(self, first: str) -> None:
        self.failed = 0
        self.users: Set[str] = set()
        self.first = self.last = first


class Stats:
    """Per-user and per-IP counters with attacker-proof memory caps."""

    def __init__(self) -> None:
        self.parsed = self.successful = self.failed = self.invalid = 0
        self.untracked = 0
        self._users: Dict[str, _UserStat] = {}
        self._ips: Dict[str, _IpStat] = {}

    def add(self, event: Event) -> None:
        self.parsed += 1
        success = event.status == "SUCCESS"
        if success:
            self.successful += 1
        else:
            self.failed += 1
        if event.kind == "invalid_user":
            self.invalid += 1

        user = self._users.get(event.user)
        if user is None and len(self._users) < MAX_TRACKED_KEYS:
            user = self._users[event.user] = _UserStat(event.timestamp)
        if user is None:
            self.untracked += 1
        else:
            user.total += 1
            if success:
                user.ok += 1
            else:
                user.fail += 1
            if len(user.ips) < MAX_SET_SIZE:
                user.ips.add(event.ip)
            user.last = event.timestamp

        if not success:
            ip = self._ips.get(event.ip)
            if ip is None and len(self._ips) < MAX_TRACKED_KEYS:
                ip = self._ips[event.ip] = _IpStat(event.timestamp)
            if ip is not None:
                ip.failed += 1
                if len(ip.users) < MAX_SET_SIZE:
                    ip.users.add(event.user)
                ip.last = event.timestamp

    def user_report(self) -> List[Dict[str, Any]]:
        rows = [
            {
                "user": name, "total": s.total, "successful": s.ok,
                "failed": s.fail, "success_rate": round(s.ok / s.total * 100, 1),
                "unique_ips": len(s.ips), "first_seen": s.first,
                "last_seen": s.last,
            }
            for name, s in self._users.items()
        ]
        return sorted(rows, key=lambda r: (-r["failed"], -r["total"], r["user"]))

    def failed_ip_report(self) -> List[Dict[str, Any]]:
        rows = [
            {
                "ip": address, "failed": s.failed, "targeted_users": len(s.users),
                "first_seen": s.first, "last_seen": s.last,
            }
            for address, s in self._ips.items()
        ]
        return sorted(rows, key=lambda r: (-r["failed"], -r["targeted_users"], r["ip"]))


# --------------------------------------------------------------------------- #
# Analyzer: the streaming pipeline
# --------------------------------------------------------------------------- #


class Analyzer:
    """parse -> order guard -> duplicate filter -> stats -> detector.

    ``on_event``, if provided, is called once per *accepted* event — after the
    order guard clamps the timestamp and after the duplicate filter drops the
    second line of an ``Invalid user`` pair, so the callback observes exactly
    the events that are counted.  This lets a UI build charts that agree with
    the KPI numbers without running a second parser.

    The callback is an observer, never part of the pipeline: if it raises, the
    exception is recorded (see ``callback_errors`` / ``callback_error_types``)
    and processing continues — statistics and detection are never skipped, and
    later callbacks still run.  Only the exception *type name* is recorded, so
    a callback bug is observable without leaking attacker-controlled log
    content (usernames, IPs, timestamps).
    """

    def __init__(self, thresholds: Thresholds, log_format: str = "auto",
                 year: Optional[int] = None, today: Optional[date] = None,
                 verbose: Optional[Callable[[str], None]] = None,
                 on_event: Optional[Callable[[Event], None]] = None) -> None:
        self.thresholds = thresholds
        self._parser = LogParser(log_format, year, today)
        self._duplicates = DuplicateFilter()
        self._detector = Detector(thresholds)
        self._verbose = verbose
        self._on_event = on_event
        self._last_ts: Optional[int] = None
        self.stats = Stats()
        self.alerts: List[Alert] = []
        self.preview: List[Event] = []
        self.total_lines = self.skipped = self.merged = self.out_of_order = 0
        self.callback_errors: int = 0
        self.callback_error_types: List[str] = []

    def feed_line(self, line: str) -> List[Alert]:
        """Process one raw line and return any alerts it triggered."""
        self.total_lines += 1
        event = self._parser.parse(line)
        if event is None:
            self.skipped += 1
            if self._verbose:
                self._verbose(f"SKIPPED line {self.total_lines}: "
                              f"{safe(line.rstrip(), 100) or '<blank line>'}")
            return []
        # Windows assume time never runs backwards.  A late line is clamped to
        # the newest time seen so far instead of corrupting the queues.
        if self._last_ts is not None and event.ts < self._last_ts:
            self.out_of_order += 1
            event = event._replace(ts=self._last_ts)
        else:
            self._last_ts = event.ts
        if not self._duplicates.accept(event):
            self.merged += 1
            return []
        if self._verbose:
            self._verbose(f"PARSED line {self.total_lines}: {event.timestamp} "
                          f"user={safe(event.user)} ip={event.ip} status={event.status}")
        self.stats.add(event)
        if self._on_event is not None:
            try:
                self._on_event(event)
            except Exception as exc:
                # A callback bug is recorded (type name only, so log content is
                # never echoed) and must not interrupt the detection pipeline.
                self.callback_errors += 1
                if len(self.callback_error_types) < 8:
                    self.callback_error_types.append(type(exc).__name__)
        if len(self.preview) < PREVIEW_LINES:
            self.preview.append(event)
        alerts = self._detector.feed(event)
        self.alerts.extend(alerts)
        return alerts

    def summary(self) -> Dict[str, int]:
        return {
            "total_lines": self.total_lines,
            "parsed_entries": self.stats.parsed,
            "successful_logins": self.stats.successful,
            "failed_logins": self.stats.failed,
            "invalid_user_events": self.stats.invalid,
            "skipped_lines": self.skipped,
            "merged_duplicate_lines": self.merged,
            "out_of_order_lines": self.out_of_order,
            "untracked_events": self.stats.untracked + self._detector.untracked,
        }

    def result(self, only_users: Optional[List[str]] = None) -> Dict[str, Any]:
        users = self.stats.user_report()
        if only_users:
            wanted = set(only_users)
            users = [row for row in users if row["user"] in wanted]
        return {
            "summary": self.summary(), "users": users,
            "failed_ips": self.stats.failed_ip_report(),
            "alerts": [alert.as_dict() for alert in self.alerts],
        }


# --------------------------------------------------------------------------- #
# Input: files, gzip, stdin, follow
# --------------------------------------------------------------------------- #


class InputError(Exception):
    """A user-facing input problem (printed without a traceback)."""


def open_text(path: Path) -> ContextManager[Iterable[str]]:
    """Open a plain, gzip-compressed or stdin (``-``) log as text lines."""
    if str(path) == "-":
        reconfigure = getattr(sys.stdin, "reconfigure", None)
        if reconfigure:
            reconfigure(errors="replace")
        return nullcontext(sys.stdin)
    with path.open("rb") as raw:
        head = raw.read(4096)
    if head[:2] == b"\x1f\x8b":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    if b"\x00" in head:
        raise InputError(f"{path} does not look like a text log "
                         "(binary data or UTF-16 encoding)")
    return path.open("r", encoding="utf-8", errors="replace")


def follow_lines(path: Path, *, from_start: bool = False,
                 poll_interval: float = 0.5,
                 should_stop: Callable[[], bool] = lambda: False,
                 sleep: Callable[[float], None] = time.sleep) -> Iterator[str]:
    """Yield lines as they are appended to *path* (like ``tail -f``).

    Handles log rotation (new inode) and truncation, and never yields a
    partially written line.  ``should_stop`` is consulted whenever the file has
    no new data; ``sleep`` is injectable for tests.
    """
    handle = path.open("rb")
    try:
        if not from_start:
            handle.seek(0, os.SEEK_END)
        inode = os.fstat(handle.fileno()).st_ino
        pending = b""
        while True:
            chunk = handle.readline(MAX_LINE_LENGTH * 2)
            if chunk:
                pending += chunk
                if pending.endswith(b"\n") or len(pending) > MAX_LINE_LENGTH * 4:
                    yield pending.decode("utf-8", errors="replace")
                    pending = b""
                continue
            if should_stop():
                if pending:
                    yield pending.decode("utf-8", errors="replace")
                return
            try:
                stat = os.stat(path)
            except FileNotFoundError:
                stat = None                     # rotation in progress
            if stat is not None and (stat.st_ino != inode or stat.st_size < handle.tell()):
                handle.close()
                handle = path.open("rb")
                inode = os.fstat(handle.fileno()).st_ino
                pending = b""
                continue
            sleep(poll_interval)
    finally:
        handle.close()


# --------------------------------------------------------------------------- #
# Output helpers
# --------------------------------------------------------------------------- #

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def safe(value: object, limit: int = 64) -> str:
    """Make attacker-controlled text safe to print on a terminal.

    Replaces control characters (ANSI escapes, bidi overrides, ...) and
    truncates very long values.
    """
    text = _CONTROL_CHARS.sub("?", str(value))
    return text if len(text) <= limit else text[:limit - 1] + "…"


def csv_safe(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in text cells."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _write_atomic(path: Path, text: str) -> None:
    """Write *text* to *path* so readers never see a half-written file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8", newline="")
    os.replace(temporary, path)


class Colors:
    """Minimal ANSI formatter; honours ``NO_COLOR``."""

    CODES = {
        "reset": "\033[0m", "bold": "\033[1m", "cyan": "\033[36m",
        "green": "\033[32m", "yellow": "\033[33m", "red": "\033[31m",
        "magenta": "\033[35m", "dim": "\033[2m",
    }

    def __init__(self, mode: str) -> None:
        self.enabled = mode == "always" or (
            mode == "auto" and sys.stdout.isatty() and "NO_COLOR" not in os.environ)

    def paint(self, value: object, *styles: str) -> str:
        text = str(value)
        if not self.enabled or not styles:
            return text
        return "".join(self.CODES[s] for s in styles) + text + self.CODES["reset"]


ALERT_COLUMNS = ("time", "ip", "user", "count", "rule", "severity",
                 "window_minutes", "detail")


def export_alerts(alerts: Iterable[Alert], directory: Path) -> Tuple[Path, Path]:
    """Write timestamped alerts CSV and JSON files into directory."""
    rows = [alert.as_dict() for alert in alerts]
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=ALERT_COLUMNS)
    writer.writeheader()
    writer.writerows([{k: csv_safe(v) for k, v in row.items()} for row in rows])

    timestamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S_%f")

    csv_path = directory / f"alerts_{timestamp}.csv"
    json_path = directory / f"alerts_{timestamp}.json"

    suffix = 1
    while csv_path.exists() or json_path.exists():
        csv_path = directory / f"alerts_{timestamp}_{suffix}.csv"
        json_path = directory / f"alerts_{timestamp}_{suffix}.json"
        suffix += 1

    _write_atomic(csv_path, buffer.getvalue())
    _write_atomic(json_path, json.dumps(rows, indent=2) + "\n")

    return csv_path, json_path


def export_report(result: Dict[str, Any], output_path: Path, output_format: str) -> None:
    """Save the full analysis as JSON or as one flat CSV (``record_type`` column)."""
    if output_format == "json":
        _write_atomic(output_path, json.dumps(result, indent=2) + "\n")
        return
    columns = (
        "record_type", "summary_key", "summary_value", "user", "total",
        "successful", "failed", "success_rate", "unique_ips", "first_seen",
        "last_seen", "ip", "targeted_users", "rule", "severity", "time",
        "count", "window_minutes", "detail",
    )
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns)
    writer.writeheader()

    def put(record_type: str, row: Dict[str, Any]) -> None:
        writer.writerow({"record_type": record_type,
                         **{k: csv_safe(v) for k, v in row.items()}})

    for key, value in result["summary"].items():
        put("summary", {"summary_key": key, "summary_value": value})
    for row in result["users"]:
        put("user", row)
    for row in result.get("failed_ips", []):
        put("failed_ip", row)
    for row in result["alerts"]:
        put("alert", row)
    _write_atomic(output_path, buffer.getvalue())


def resolve_export_format(output_path: Optional[Path],
                          requested: Optional[str]) -> Optional[str]:
    """Use an explicit export format or infer it from the file extension."""
    if output_path is None:
        return None
    if requested:
        return requested
    inferred = {".json": "json", ".csv": "csv"}.get(output_path.suffix.lower())
    if inferred is None:
        raise ValueError("Cannot infer export format; use --export-format json or csv.")
    return inferred


# --------------------------------------------------------------------------- #
# Terminal reports
# --------------------------------------------------------------------------- #

_SEVERITY_COLOR = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan"}


def format_alert(alert: Alert, colors: Colors) -> str:
    label = colors.paint(alert.severity, "bold", _SEVERITY_COLOR[alert.severity])
    return (f"[{label}] {alert.rule}  ip={alert.ip} user={safe(alert.user)}\n"
            f"  {alert.timestamp} | {alert.count} signal(s) in "
            f"{alert.window_minutes} min — {alert.detail}")


def print_preview(events: List[Event], colors: Colors) -> None:
    print("\n" + colors.paint(f"Preview (first {PREVIEW_LINES} parsed entries)", "bold", "cyan"))
    if not events:
        print(colors.paint("No supported SSH authentication entries.", "yellow"))
        return
    for event in events:
        style = "green" if event.status == "SUCCESS" else "red"
        status = colors.paint(event.status, "bold", style)
        print(f"{event.timestamp}  user={safe(event.user, 16):<16} "
              f"ip={event.ip:<39} status={status}")


def print_summary(summary: Dict[str, int], colors: Colors) -> None:
    print("\n" + colors.paint("Summary", "bold", "cyan"))
    print(f"Total lines read: {summary['total_lines']}")
    print(f"Parsed successfully: {summary['parsed_entries']}")
    print(f"Successful logins: {colors.paint(summary['successful_logins'], 'green')}")
    print(f"Failed logins: {colors.paint(summary['failed_logins'], 'red')}")
    print(f"Invalid-user events: {colors.paint(summary['invalid_user_events'], 'yellow')}")
    print(f"Skipped / unsupported lines: {summary['skipped_lines']}")
    print(f"Merged duplicate invalid-user lines: {summary['merged_duplicate_lines']}")
    if summary["out_of_order_lines"]:
        print(colors.paint(
            f"Out-of-order lines (time clamped): {summary['out_of_order_lines']}", "yellow"))
    if summary["untracked_events"]:
        print(colors.paint(
            f"Events beyond tracking caps: {summary['untracked_events']}", "yellow"))
    print(f"Check: {summary['parsed_entries']} parsed + "
          f"{summary['merged_duplicate_lines']} merged + {summary['skipped_lines']} "
          f"skipped = {summary['total_lines']} total")


def print_user_report(report: List[Dict[str, Any]], colors: Colors) -> None:
    print("\n" + colors.paint("User analysis", "bold", "cyan"))
    if not report:
        print(colors.paint("No matching users found.", "yellow"))
        return
    print(f"{'User':<18} {'Total':>5} {'OK':>5} {'Fail':>5} {'Rate':>7} {'IPs':>4}")
    print(colors.paint("-" * 55, "dim"))
    for row in report:
        failed = colors.paint(f"{row['failed']:>5}", "red") if row["failed"] else f"{0:>5}"
        ok = colors.paint(f"{row['successful']:>5}", "green") if row["successful"] else f"{0:>5}"
        print(f"{safe(row['user'], 18):<18} {row['total']:>5} {ok} {failed} "
              f"{row['success_rate']:>6.1f}% {row['unique_ips']:>4}")


def print_failed_ip_report(report: List[Dict[str, Any]], limit: int, colors: Colors) -> None:
    print("\n" + colors.paint(f"Top {limit} source IPs by failed logins", "bold", "cyan"))
    if not report:
        print(colors.paint("No failed logins found.", "green"))
        return
    print(f"{'IP address':<39} {'Fails':>5} {'Users':>5}  Last seen")
    print(colors.paint("-" * 75, "dim"))
    for row in report[:limit]:
        failed = colors.paint(f"{row['failed']:>5}", "red")
        print(f"{row['ip']:<39} {failed} {row['targeted_users']:>5}  {row['last_seen']}")


def print_alert_report(alerts: List[Alert], colors: Colors) -> None:
    print("\n" + colors.paint("Security anomaly alerts", "bold", "magenta"))
    if not alerts:
        print(colors.paint("No configured anomaly threshold was reached.", "green"))
        return
    for alert in alerts:
        print(format_alert(alert, colors))


def print_alert_summary_table(alerts: List[Alert], colors: Colors) -> None:
    print("\n" + colors.paint("Alert summary", "bold", "magenta"))
    print(f"{'Rule':<24} {'Severity':<9} {'Alerts':>6}  Top source")
    print(colors.paint("-" * 60, "dim"))
    for rule, (severity, _) in RULES.items():
        matching = [a for a in alerts if a.rule == rule]
        top = max(matching, key=lambda a: a.count) if matching else None
        source = f"{top.ip}/{safe(top.user, 20)}" if top else "-"
        count = colors.paint(f"{len(matching):>6}", "red") if matching else f"{0:>6}"
        print(f"{rule:<24} {severity if matching else '-':<9} {count}  {source}")


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not an integer") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _year(text: str) -> int:
    value = _positive_int(text)
    if not 1970 <= value <= 9999:
        raise argparse.ArgumentTypeError("year must be between 1970 and 9999")
    return value


def _poll_interval(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentry",
        description="Analyze SSH authentication logs with streaming sliding-window "
                    "attack detection (amortized O(1) per event).",
    )
    parser.add_argument("logfile", nargs="?", type=Path,
                        default=Path(__file__).with_name("sample_auth.log"),
                        help="log file, .gz file, or - for stdin "
                             "(default: sample_auth.log)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--format", choices=LOG_FORMATS, dest="log_format", default="auto",
                        help="input format: project (ISO date), syslog (Linux auth.log), "
                             "rfc3339 (modern rsyslog/journald) or auto (default)")
    parser.add_argument("--year", type=_year, metavar="YEAR",
                        help="year of the first line for syslog logs (default: inferred)")
    parser.add_argument("--window-minutes", type=_positive_int, default=15, metavar="MINUTES",
                        help="sliding window for all detectors (default: 15)")
    parser.add_argument("--brute-force-threshold", "--min-failures", type=_positive_int,
                        dest="brute_force_threshold", default=8, metavar="COUNT",
                        help="failures for the same IP + user (default: 8)")
    parser.add_argument("--spray-threshold", type=_positive_int, default=6, metavar="COUNT",
                        help="distinct users failed by one IP (default: 6)")
    parser.add_argument("--distributed-threshold", type=_positive_int, default=6, metavar="COUNT",
                        help="distinct IPs failing one user (default: 6)")
    parser.add_argument("--enumeration-threshold", type=_positive_int, default=5, metavar="COUNT",
                        help="invalid usernames tried by one IP (default: 5)")
    parser.add_argument("--compromise-threshold", type=_positive_int, default=3, metavar="COUNT",
                        help="failures before a later success alert (default: 3)")
    parser.add_argument("--cooldown-minutes", type=_positive_int, metavar="MINUTES",
                        help="minimum time between repeat alerts for one profile "
                             "(default: the window)")
    parser.add_argument("--user", action="append", metavar="USERNAME",
                        help="show only this user in the user table (repeatable)")
    parser.add_argument("--top-ips", type=_positive_int, default=5, metavar="COUNT",
                        help="source IPs to show in the failed-login ranking (default: 5)")
    parser.add_argument("--no-user-report", action="store_true", help="hide the user table")
    parser.add_argument("--no-ip-report", action="store_true", help="hide the failed-IP table")
    parser.add_argument("--no-alerts", action="store_true", help="hide alerts and the alert summary")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help="ANSI colors (default: auto; NO_COLOR is honoured)")
    parser.add_argument("--json", action="store_true",
                        help="print the full report as JSON (alerts as JSON lines "
                             "with --follow)")
    parser.add_argument("--output", type=Path, metavar="FILE",
                        help="save the full report to FILE (.json or .csv)")
    parser.add_argument("--export-format", choices=("json", "csv"), dest="export_format",
                        help="format for --output when the extension is not .json/.csv")
    parser.add_argument("--alerts-dir", type=Path, metavar="DIR",
                        help="write alerts.csv and alerts.json into DIR")
    parser.add_argument("--follow", action="store_true",
                        help="keep watching the file and print alerts as lines appear")
    parser.add_argument("--from-start", action="store_true",
                        help="with --follow: process existing content first")
    parser.add_argument("--poll-interval", type=_poll_interval, default=0.5, metavar="SECONDS",
                        help="with --follow: seconds between checks (default: 0.5)")
    parser.add_argument("--verbose", action="store_true",
                        help="print every parsed and skipped line to stderr")
    return parser


def _check_input_path(path: Path) -> None:
    if not path.exists():
        raise InputError(f"file not found: {path}\n"
                         "Hint: check the path, e.g. python3 logsentry.py sample_auth.log")
    if not path.is_file():
        raise InputError(f"not a regular file: {path}")
    if path.stat().st_size == 0:
        raise InputError(f"log file is empty: {path}")


def _run(args: argparse.Namespace) -> int:
    parser = build_parser()
    if args.from_start and not args.follow:
        parser.error("--from-start requires --follow")
    if args.follow and str(args.logfile) == "-":
        parser.error("--follow needs a file path, not stdin")
    if args.follow and args.logfile.suffix == ".gz":
        parser.error("--follow cannot watch a compressed file")

    thresholds = Thresholds(
        window_minutes=args.window_minutes, brute_force=args.brute_force_threshold,
        spray=args.spray_threshold, distributed=args.distributed_threshold,
        enumeration=args.enumeration_threshold, compromise=args.compromise_threshold,
        cooldown_minutes=args.cooldown_minutes,
    )
    try:
        export_format = resolve_export_format(args.output, args.export_format)
    except ValueError as error:
        parser.error(str(error))

    verbose = (lambda message: print(message, file=sys.stderr)) if args.verbose else None
    analyzer = Analyzer(thresholds, args.log_format, args.year, verbose=verbose)
    colors = Colors(args.color)

    try:
        if str(args.logfile) != "-":
            _check_input_path(args.logfile)
        if args.follow:
            print(f"Following {args.logfile} (Ctrl-C to stop)...", file=sys.stderr)
            try:
                for line in follow_lines(args.logfile, from_start=args.from_start,
                                         poll_interval=args.poll_interval):
                    for alert in analyzer.feed_line(line):
                        print(json.dumps(alert.as_dict()) if args.json
                              else format_alert(alert, colors), flush=True)
            except KeyboardInterrupt:
                print("\nStopped.", file=sys.stderr)
        else:
            with open_text(args.logfile) as handle:
                for line in handle:
                    analyzer.feed_line(line)
    except InputError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"Error: permission denied: {args.logfile}\n"
              "Hint: system logs such as /var/log/auth.log usually need sudo, "
              "or copy the file to a folder you own first.", file=sys.stderr)
        return 1
    except (OSError, EOFError) as error:
        print(f"Error: could not read {args.logfile}: {error}", file=sys.stderr)
        return 1

    if analyzer.total_lines == 0:
        print(f"Error: no input lines in {args.logfile}", file=sys.stderr)
        return 1
    if analyzer.stats.parsed == 0:
        print(f"Warning: no SSH login events parsed from {args.logfile} "
              f"(format={args.log_format}, {analyzer.skipped} line(s) skipped).\n"
              "Hint: try --format syslog, rfc3339 or project.", file=sys.stderr)

    result = analyzer.result(args.user)
    try:
        if export_format:
            export_report(result, args.output, export_format)
        alert_paths = export_alerts(analyzer.alerts, args.alerts_dir) if args.alerts_dir else None
    except OSError as error:
        print(f"Error: could not save report: {error}", file=sys.stderr)
        return 1

    if args.json:
        if not args.follow:
            print(json.dumps(result, indent=2))
        return 0

    print_preview(analyzer.preview, colors)
    print_summary(result["summary"], colors)
    if not args.no_user_report:
        print_user_report(result["users"], colors)
    if not args.no_ip_report:
        print_failed_ip_report(result["failed_ips"], args.top_ips, colors)
    if not args.no_alerts:
        if not args.follow:               # already printed live in follow mode
            print_alert_report(analyzer.alerts, colors)
        print_alert_summary_table(analyzer.alerts, colors)
    if alert_paths:
        print(f"\nSaved alerts: {alert_paths[0]} and {alert_paths[1]}")
    if export_format:
        print(f"Saved {export_format.upper()} report: {args.output}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point; returns a process exit code."""
    try:
        return _run(build_parser().parse_args(argv))
    except BrokenPipeError:                       # e.g. `... | head`
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 0
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())