"""Tests for timeline aggregation and the analyzer event callback."""
import unittest
from datetime import datetime

from dashboard_utils.timeline import (
    GRANULARITIES,
    aggregate_timeline,
    aggregate_values,
    choose_granularity_seconds,
    failed_logins_by_minute,
    ts_to_datetime,
)
from logsentry import Analyzer, Event, Thresholds, _to_seconds

BASE = _to_seconds(2026, 11, 30, 0, 0, 0)  # 2026-11-30 00:00:00


def ev(ts, status="FAILED", user="alice", ip="10.0.0.1"):
    return Event(ts=ts, timestamp=f"t{ts}", host="-", user=user, ip=ip,
                 status=status, method="password", kind="login", notice=False)


class TimelineTests(unittest.TestCase):
    def test_aggregate_minute_buckets(self):
        events = [ev(BASE), ev(BASE + 30), ev(BASE + 60), ev(BASE + 90, status="SUCCESS")]
        frame = aggregate_timeline(events, granularity="minute")
        self.assertEqual(list(frame["failed"]), [2, 1])
        self.assertEqual(list(frame["successful"]), [0, 1])
        self.assertEqual(list(frame["time"]),
                         [ts_to_datetime(BASE), ts_to_datetime(BASE + 60)])

    def test_aggregate_hour_buckets(self):
        events = [ev(BASE), ev(BASE + 1800), ev(BASE + 3600), ev(BASE + 7200)]
        frame = aggregate_timeline(events, granularity="hour")
        self.assertEqual(list(frame["failed"]), [2, 1, 1])

    def test_auto_granularity_by_span(self):
        self.assertEqual(choose_granularity_seconds([ev(BASE), ev(BASE + 60)], "auto"), 60)
        self.assertEqual(choose_granularity_seconds([ev(BASE), ev(BASE + 3 * 3600)], "auto"), 300)
        self.assertEqual(choose_granularity_seconds([ev(BASE), ev(BASE + 24 * 3600)], "auto"), 900)
        self.assertEqual(choose_granularity_seconds([ev(BASE), ev(BASE + 72 * 3600)], "auto"), 3600)

    def test_empty_input(self):
        self.assertTrue(aggregate_timeline([], "auto").empty)
        self.assertTrue(aggregate_values([], "auto").empty)
        self.assertEqual(failed_logins_by_minute([], "auto"), [])

    def test_granularity_validation(self):
        with self.assertRaises(ValueError):
            choose_granularity_seconds([ev(BASE)], "bogus")

    def test_ts_to_datetime(self):
        self.assertEqual(ts_to_datetime(BASE), datetime(2026, 11, 30, 0, 0, 0))
        self.assertEqual(ts_to_datetime(BASE + 61), datetime(2026, 11, 30, 0, 1, 1))

    def test_aggregate_values(self):
        frame = aggregate_values([BASE, BASE, BASE + 60, BASE + 60, BASE + 120], "minute")
        self.assertEqual(list(frame["count"]), [2, 2, 1])
        self.assertEqual(list(frame["time"]), [
            ts_to_datetime(BASE), ts_to_datetime(BASE + 60), ts_to_datetime(BASE + 120),
        ])

    def test_granularities_are_defined(self):
        self.assertEqual(GRANULARITIES["minute"], 60)
        self.assertEqual(GRANULARITIES["5min"], 300)
        self.assertEqual(GRANULARITIES["15min"], 900)
        self.assertEqual(GRANULARITIES["hour"], 3600)


class EventCallbackTests(unittest.TestCase):
    def test_callback_receives_only_accepted_events(self):
        events = []
        analyzer = Analyzer(Thresholds(), "syslog", year=2026, on_event=events.append)
        analyzer.feed_line("Nov 30 09:10:01 h sshd[1]: Invalid user zed from 198.51.100.1 port 9")
        analyzer.feed_line("Nov 30 09:10:01 h sshd[1]: Failed password for invalid user zed from 198.51.100.1 port 9 ssh2")
        analyzer.feed_line("garbage")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].user, "zed")
        self.assertEqual(analyzer.summary()["parsed_entries"], 1)
        self.assertEqual(analyzer.summary()["merged_duplicate_lines"], 1)

    def test_callback_events_match_summary_counts(self):
        events = []
        analyzer = Analyzer(Thresholds(), "syslog", year=2026, on_event=events.append)
        lines = [
            "Nov 30 09:01:10 h sshd[1]: Failed password for admin from 203.0.113.10 port 1 ssh2",
            "Nov 30 09:01:22 h sshd[1]: Failed password for admin from 203.0.113.10 port 2 ssh2",
            "Nov 30 09:02:00 h sshd[1]: Accepted password for admin from 203.0.113.10 port 3 ssh2",
        ]
        for line in lines:
            analyzer.feed_line(line)
        summary = analyzer.summary()
        self.assertEqual(len(events), summary["parsed_entries"])
        self.assertEqual(sum(1 for e in events if e.status == "FAILED"),
                         summary["failed_logins"])
        self.assertEqual(sum(1 for e in events if e.status == "SUCCESS"),
                         summary["successful_logins"])

    def test_callback_receives_clamped_timestamps_out_of_order(self):
        # Out-of-order lines are clamped (not fatal); the callback must see
        # non-decreasing timestamps and exactly the accepted events.
        events = []
        analyzer = Analyzer(Thresholds(), "syslog", year=2026, on_event=events.append)
        line = ("Nov 30 10:00:{:02d} h sshd[1]: Failed password for root "
                "from 203.0.113.5 port 1 ssh2")
        for second in (30, 10, 20, 40):
            analyzer.feed_line(line.format(second))
        summary = analyzer.summary()
        self.assertEqual(summary["out_of_order_lines"], 2)
        self.assertEqual([e.ts for e in events], sorted(e.ts for e in events))
        self.assertEqual(len(events), summary["parsed_entries"])

    def test_callback_skips_non_ssh_and_merged_lines(self):
        events = []
        analyzer = Analyzer(Thresholds(), "syslog", year=2026, on_event=events.append)
        analyzer.feed_line("Nov 30 09:00:01 h CRON[1]: session opened for user root")
        analyzer.feed_line("Nov 30 09:01:01 h sshd[1]: Invalid user z from 198.51.100.1 port 1")
        analyzer.feed_line("Nov 30 09:01:01 h sshd[1]: Failed password for invalid user z from 198.51.100.1 port 1 ssh2")
        analyzer.feed_line("")
        summary = analyzer.summary()
        self.assertEqual(len(events), 1)
        self.assertEqual(summary["parsed_entries"], 1)
        self.assertEqual(summary["skipped_lines"], 2)
        self.assertEqual(summary["merged_duplicate_lines"], 1)

    def test_raising_callback_propagates(self):
        # The callback is a trusted observer; a bug in it must surface rather
        # than be silently swallowed, so the analyzer propagates the exception.
        def boom(event):
            raise RuntimeError("callback failure")

        analyzer = Analyzer(Thresholds(), "syslog", year=2026, on_event=boom)
        with self.assertRaises(RuntimeError):
            analyzer.feed_line("Nov 30 09:01:01 h sshd[1]: Failed password for root "
                               "from 203.0.113.5 port 1 ssh2")


if __name__ == "__main__":
    unittest.main()
