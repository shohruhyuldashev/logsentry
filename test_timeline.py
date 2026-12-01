"""Tests for timeline aggregation and the analyzer event callback."""
import unittest
from datetime import datetime
from pathlib import Path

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
SAMPLE = Path(__file__).resolve().parent / "sample_syslog_auth.log"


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
        # Out-of-order lines are clamped (not fatal). The callback must observe
        # the *normalised* `event.ts` (10 and 20 clamped up to 30), while the
        # `event.timestamp` string stays as written in the log.
        events = []
        analyzer = Analyzer(Thresholds(), "syslog", year=2026, on_event=events.append)
        line = ("Nov 30 10:00:{:02d} h sshd[1]: Failed password for root "
                "from 203.0.113.5 port 1 ssh2")
        for second in (30, 10, 20, 40):
            analyzer.feed_line(line.format(second))
        summary = analyzer.summary()
        self.assertEqual(summary["out_of_order_lines"], 2)
        t30 = _to_seconds(2026, 11, 30, 10, 0, 30)
        t40 = _to_seconds(2026, 11, 30, 10, 0, 40)
        self.assertEqual([e.ts for e in events], [t30, t30, t30, t40])
        self.assertEqual([e.timestamp for e in events],
                         ["Nov 30 10:00:30", "Nov 30 10:00:10",
                          "Nov 30 10:00:20", "Nov 30 10:00:40"])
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

    def test_raising_callback_still_completes_processing(self):
        # A raising callback must not interrupt stats or detection.
        events = []

        def flaky(event):
            events.append(event)
            if event.user == "root":
                raise RuntimeError("observer bug")

        analyzer = Analyzer(Thresholds(window_minutes=2, brute_force=5),
                            "syslog", year=2026, on_event=flaky)
        line = ("Nov 30 09:01:{:02d} h sshd[1]: Failed password for root "
                "from 203.0.113.5 port 1 ssh2")
        for i in range(5):
            analyzer.feed_line(line.format(i))
        summary = analyzer.summary()
        self.assertEqual(summary["parsed_entries"], 5)
        self.assertEqual(summary["failed_logins"], 5)
        self.assertEqual(len(events), summary["parsed_entries"])
        self.assertEqual([a.rule for a in analyzer.alerts], ["BRUTE_FORCE"])
        self.assertEqual(analyzer.callback_errors, 5)

    def test_callback_continues_after_failure(self):
        seen = []

        def flaky(event):
            seen.append(event.user)
            if len(seen) == 1:
                raise ValueError("first callback fails")

        analyzer = Analyzer(Thresholds(), "syslog", year=2026, on_event=flaky)
        for i in range(3):
            analyzer.feed_line(f"Nov 30 09:00:{i:02d} h sshd[1]: Failed password "
                               f"for u{i} from 203.0.113.5 port 1 ssh2")
        self.assertEqual(analyzer.callback_errors, 1)
        self.assertEqual(seen, ["u0", "u1", "u2"])
        self.assertEqual(analyzer.summary()["parsed_entries"], 3)

    def test_callback_error_does_not_expose_log_content(self):
        # Only the exception type name is recorded — never the message, which
        # may embed the username / IP / line from the log.
        def boom(event):
            raise RuntimeError(f"failed for {event.user} from {event.ip}")

        analyzer = Analyzer(Thresholds(), "syslog", year=2026, on_event=boom)
        analyzer.feed_line("Nov 30 09:00:01 h sshd[1]: Failed password for "
                           "secretuser from 203.0.113.99 port 1 ssh2")
        self.assertEqual(analyzer.callback_errors, 1)
        self.assertEqual(analyzer.callback_error_types, ["RuntimeError"])
        recorded = " ".join(analyzer.callback_error_types)
        self.assertNotIn("secretuser", recorded)
        self.assertNotIn("203.0.113.99", recorded)

    def test_callback_does_not_alter_detection(self):
        # Enabling the observer must not change detection or statistics.
        thr = Thresholds(window_minutes=15, brute_force=5, spray=6,
                         distributed=6, enumeration=5, compromise=3)
        lines = SAMPLE.read_text(encoding="utf-8").splitlines()

        baseline = Analyzer(thr, "syslog", year=2026)
        for line in lines:
            baseline.feed_line(line)

        with_callback = Analyzer(thr, "syslog", year=2026, on_event=lambda e: None)
        for line in lines:
            with_callback.feed_line(line)

        self.assertEqual(with_callback.result()["alerts"], baseline.result()["alerts"])
        self.assertEqual(with_callback.summary(), baseline.summary())


if __name__ == "__main__":
    unittest.main()
