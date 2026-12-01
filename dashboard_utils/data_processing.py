"""Shared analysis helpers for the dashboard.

The dashboard needs one source of truth for KPIs, charts and the incident
report.  :func:`analyze_lines` runs a single :class:`Analyzer` pass and, via its
``on_event`` callback, captures the exact events the engine counted.  Everything
downstream derives from that one result + event list.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import pandas as pd

from logsentry import Alert, Analyzer, Event, Thresholds

__all__ = [
    "alerts_frame",
    "analyze_lines",
    "first_seen",
    "last_seen",
    "unique_accounts",
    "unique_source_ips",
    "unique_values",
]


def analyze_lines(
    lines: Iterable[str],
    thresholds: Thresholds,
    log_format: str = "auto",
    year: Optional[int] = None,
) -> Tuple[Analyzer, List[Event]]:
    """Feed *lines* through a fresh :class:`Analyzer`; return it and its events.

    The returned event list contains every event the analyzer *accepted*
    (already parsed, order-clamped and duplicate-filtered).
    """
    events: List[Event] = []
    analyzer = Analyzer(
        thresholds, log_format=log_format, year=year, on_event=events.append
    )
    for line in lines:
        analyzer.feed_line(line)
    return analyzer, events


def alerts_frame(alerts: Sequence[Alert]) -> pd.DataFrame:
    """Convert a list of :class:`Alert` objects into a sortable DataFrame.

    ``ts`` is the comparable seconds (for chronological sorting); ``time`` is the
    human-readable timestamp exactly as written in the log.
    """
    return pd.DataFrame(
        [
            {
                "time": alert.timestamp,
                "ts": alert.ts,
                "rule": alert.rule,
                "severity": alert.severity,
                "ip": alert.ip,
                "user": alert.user,
                "count": alert.count,
                "window_minutes": alert.window_minutes,
                "detail": alert.detail,
            }
            for alert in alerts
        ],
        columns=[
            "time", "ts", "rule", "severity", "ip", "user", "count",
            "window_minutes", "detail",
        ],
    )


def unique_values(events: Sequence[Event], attribute: str) -> int:
    """Count distinct values of an ``Event`` attribute across accepted events."""
    return len({getattr(event, attribute) for event in events})


def unique_source_ips(events: Sequence[Event]) -> int:
    """Number of distinct source IP addresses in the accepted events."""
    return unique_values(events, "ip")


def unique_accounts(events: Sequence[Event]) -> int:
    """Number of distinct usernames in the accepted events."""
    return unique_values(events, "user")


def first_seen(events: Sequence[Event]) -> Optional[str]:
    """Human-readable timestamp of the earliest accepted event, if any."""
    from .timeline import ts_to_datetime

    if not events:
        return None
    return ts_to_datetime(min(event.ts for event in events)).strftime("%Y-%m-%d %H:%M:%S")


def last_seen(events: Sequence[Event]) -> Optional[str]:
    """Human-readable timestamp of the latest accepted event, if any."""
    from .timeline import ts_to_datetime

    if not events:
        return None
    return ts_to_datetime(max(event.ts for event in events)).strftime("%Y-%m-%d %H:%M:%S")
