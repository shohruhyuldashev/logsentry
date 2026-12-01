"""Time-series aggregation for the authentication-activity timeline.

The dashboard feeds this module the exact events accepted by
:class:`logsentry.Analyzer` (via its ``on_event`` callback), i.e. events that
already passed the parser, the out-of-order clamp and the ``Invalid user``
duplicate filter.  The timeline therefore always agrees with the KPI numbers
produced by the same pipeline — there is no second parser here.
"""

from __future__ import annotations

from collections import Counter
from datetime import date, datetime, time, timedelta
from typing import Iterable, List, Optional, Sequence, Tuple

import pandas as pd

from logsentry import Analyzer, Event, Thresholds

__all__ = [
    "GRANULARITIES",
    "aggregate_timeline",
    "aggregate_values",
    "choose_granularity_seconds",
    "failed_logins_by_minute",
    "ts_to_datetime",
]

# Human-selectable time buckets and their width in seconds.
GRANULARITIES = {
    "minute": 60,
    "5min": 300,
    "15min": 900,
    "hour": 3600,
}

_GRANULARITY_LABELS = {
    "minute": "1 minute",
    "5min": "5 minutes",
    "15min": "15 minutes",
    "hour": "1 hour",
    "auto": "Automatic",
}


def ts_to_datetime(ts: int) -> datetime:
    """Convert LogSentry epoch-like seconds to a naive :class:`datetime`."""
    ordinal, seconds_in_day = divmod(ts, 86_400)
    return datetime.combine(date.fromordinal(ordinal), time()) + timedelta(
        seconds=seconds_in_day
    )


def _bucket_start(ts: int, granularity_seconds: int) -> int:
    return ts - (ts % granularity_seconds)


def _choose_granularity(values: Sequence[int], requested: str) -> int:
    """Resolve a granularity string (or ``"auto"``) to a bucket width in seconds.

    ``auto`` picks a width from the span of the data so a short sample is shown
    per-minute while a multi-day log is shown per-hour — keeping the X axis
    readable without losing resolution.
    """
    if requested not in ("auto",) and requested not in GRANULARITIES:
        raise ValueError(f"unknown granularity: {requested}")
    if requested != "auto":
        return GRANULARITIES[requested]

    if not values:
        return GRANULARITIES["minute"]
    span = max(values) - min(values)
    if span <= 2 * 3600:        # up to 2 hours
        return GRANULARITIES["minute"]
    if span <= 12 * 3600:       # up to 12 hours
        return GRANULARITIES["5min"]
    if span <= 48 * 3600:       # up to 2 days
        return GRANULARITIES["15min"]
    return GRANULARITIES["hour"]


def choose_granularity_seconds(events: Sequence[Event], requested: str = "auto") -> int:
    """Resolve a granularity for a list of events (see :func:`_choose_granularity`)."""
    return _choose_granularity([event.ts for event in events], requested)


def aggregate_values(values: Iterable[int], granularity: str = "auto") -> pd.DataFrame:
    """Bucket comparable seconds into a ``DataFrame`` with ``time`` and ``count``.

    Used for the alert-distribution histogram; empty input yields an empty frame
    with the right columns.
    """
    vals = list(values)
    if not vals:
        return pd.DataFrame(
            {"time": pd.Series(dtype="datetime64[ns]"), "count": pd.Series(dtype="int64")}
        )
    seconds = _choose_granularity(vals, granularity)
    counts: "Counter[int]" = Counter(_bucket_start(v, seconds) for v in vals)
    keys = sorted(counts)
    frame = pd.DataFrame(
        {
            "time": [ts_to_datetime(key) for key in keys],
            "count": [counts[key] for key in keys],
        }
    )
    frame["time"] = pd.to_datetime(frame["time"])
    return frame


def aggregate_timeline(events: Sequence[Event], granularity: str = "auto") -> pd.DataFrame:
    """Return a ``DataFrame`` with columns ``time``, ``failed``, ``successful``.

    Rows are chronological buckets at the chosen granularity.  Buckets with no
    events are omitted; empty input yields an empty frame with the right
    columns.
    """
    seconds = choose_granularity_seconds(events, granularity)
    failed: "Counter[int]" = Counter()
    successful: "Counter[int]" = Counter()
    for event in events:
        key = _bucket_start(event.ts, seconds)
        if event.status == "SUCCESS":
            successful[key] += 1
        else:
            failed[key] += 1

    keys = sorted(set(failed) | set(successful))
    frame = pd.DataFrame(
        {
            "time": [ts_to_datetime(key) for key in keys],
            "failed": [failed[key] for key in keys],
            "successful": [successful[key] for key in keys],
        }
    )
    if not frame.empty:
        frame["time"] = pd.to_datetime(frame["time"])
    return frame


def failed_logins_by_minute(
    lines: Iterable[str], log_format: str = "auto", year: Optional[int] = None
) -> List[Tuple[str, int]]:
    """Return chronological ``(minute-label, failed-count)`` rows.

    Kept for backward compatibility with earlier dashboard code and tests.  It now
    routes the raw lines through :class:`Analyzer` (with an ``on_event``
    callback) so it shares the exact parse / clamp / duplicate-filter semantics
    of the CLI instead of re-implementing them.
    """
    events: List[Event] = []
    analyzer = Analyzer(
        Thresholds(), log_format=log_format, year=year, on_event=events.append
    )
    for line in lines:
        analyzer.feed_line(line)

    failed: "Counter[int]" = Counter(
        _bucket_start(event.ts, GRANULARITIES["minute"])
        for event in events
        if event.status == "FAILED"
    )
    rows: List[Tuple[str, int]] = []
    for key in sorted(failed):
        stamp = ts_to_datetime(key)
        rows.append((stamp.strftime("%Y-%m-%d %H:%M"), failed[key]))
    return rows
