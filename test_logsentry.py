import contextlib
import csv
import gzip
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

import logsentry
from logsentry import (
    Analyzer, Detector, DuplicateFilter, Event, Stats, Thresholds,
    csv_safe, detect_anomalies, export_alerts, export_report, follow_lines,
    main, normalize_ip, parse_line, resolve_export_format, safe,
)

TODAY = date(2026, 11, 29)


def ev(seconds, user="alice", ip="10.0.0.1", status="FAILED",
       kind="login", notice=False):
    """Build an Event at ``seconds`` without going through the parser."""
    return Event(ts=seconds, timestamp=f"t{seconds}", host="-", user=user,
                 ip=ip, status=status, method="password", kind=kind, notice=notice)


def run_cli(*argv, stdin=None):
    """Run main() and return (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    patches = [contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)]
    if stdin is not None:
        patches.append(mock.patch("sys.stdin", io.StringIO(stdin)))
    with contextlib.ExitStack() as stack:
        for patch in patches:
            stack.enter_context(patch)
        try:
            code = main(list(argv))
        except SystemExit as exit_:       # argparse errors
            code = exit_.code
    return code, out.getvalue(), err.getvalue()


class ParseLineTests(unittest.TestCase):
    def test_project_format_discovers_any_username(self):
        event = parse_line("2025-01-15 10:24:02 sshd[1234]: Accepted password "
                           "for user new_employee from 10.20.30.40")
        self.assertEqual((event.user, event.status), ("new_employee", "SUCCESS"))

    def test_syslog_failed_password(self):
        event = parse_line("Jan 15 10:23:45 server-01 sshd[1234]: Failed password "
                           "for root from 203.0.113.7 port 443 ssh2", year=2025)
        self.assertEqual((event.host, event.user, event.status),
                         ("server-01", "root", "FAILED"))

    def test_sshd_session_process_name_is_supported(self):
        event = parse_line("Nov 29 10:00:00 host sshd-session[77]: Failed password "
                           "for root from 203.0.113.7 port 1 ssh2", year=2026)
        self.assertIsNotNone(event)

    def test_rfc3339_timezone_is_normalised(self):
        local = parse_line("2025-01-15T10:00:00+02:00 host sshd[1]: Failed password "
                           "for bob from 10.0.0.1 port 1 ssh2")
        utc = parse_line("2025-01-15 08:00:00 sshd[1]: Failed password for user bob "
                         "from 10.0.0.1")
        zulu = parse_line("2025-01-15T08:00:00.123456Z host sshd[1]: Failed password "
                          "for bob from 10.0.0.1 port 1 ssh2")
        self.assertEqual(local.ts, utc.ts)
        self.assertEqual(zulu.ts, utc.ts)

    def test_publickey_ipv6_and_key_fingerprint_suffix(self):
        event = parse_line("2025-01-15 10:24:02 sshd[22]: Accepted publickey for dev.ops "
                           "from 2001:db8:0:0:0:0:0:8 port 22 ssh2: RSA SHA256:abc")
        self.assertEqual((event.method, event.ip), ("publickey", "2001:db8::8"))

    def test_ipv4_mapped_ipv6_is_the_same_host(self):
        self.assertEqual(normalize_ip("::ffff:203.0.113.9"), "203.0.113.9")
        self.assertEqual(normalize_ip("[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(normalize_ip("fe80::1%eth0"), "fe80::1")

    def test_ipv4_fast_path_matches_strict_validation(self):
        for bad in ("010.0.0.1", "256.1.1.1", "1.2.3", "1.2.3.4.5", "1..2.3", "1.2.3.٤"):
            self.assertIsNone(normalize_ip(bad), bad)
        self.assertEqual(normalize_ip("0.0.0.0"), "0.0.0.0")
        self.assertEqual(normalize_ip("203.0.113.9"), "203.0.113.9")

    def test_invalid_user_variants(self):
        notice = parse_line("Jan 15 10:23:45 host sshd[1]: Invalid user intruder "
                            "from 198.51.100.9 port 4", year=2025)
        failed = parse_line("Jan 15 10:23:46 host sshd[1]: Failed password for invalid "
                            "user intruder from 198.51.100.9 port 4 ssh2", year=2025)
        self.assertTrue(notice.notice)
        self.assertEqual((notice.kind, notice.status), ("invalid_user", "FAILED"))
        self.assertFalse(failed.notice)
        self.assertEqual(failed.kind, "invalid_user")

    def test_unsupported_and_malformed_lines_are_skipped(self):
        for line in ("this is garbage", "", "   ",
                     "2025-01-15 10:23:45 sshd[1]: Failed password for alice from 999.1.1.1",
                     "2025-99-15 10:23:45 sshd[1]: Failed password for alice from 10.0.0.1",
                     "2025-01-15 25:00:00 sshd[1]: Failed password for alice from 10.0.0.1",
                     "Jan 15 10:23:45 host CRON[1]: session opened for user root",
                     "x" * 5000):
            self.assertIsNone(parse_line(line, year=2025), line[:40])

    def test_username_cannot_forge_the_source_ip(self):
        # An attacker-chosen username containing a fake "from <ip>" clause.
        line = ("Nov 29 10:00:00 host sshd[1]: Failed password for invalid user a "
                "from 10.0.0.1 from 203.0.113.5 port 22 ssh2")
        self.assertIsNone(parse_line(line, year=2026))

    def test_long_username_is_truncated(self):
        event = parse_line("2025-01-15 10:00:00 sshd[1]: Failed password for "
                           + "u" * 400 + " from 10.0.0.1")
        self.assertEqual(len(event.user), logsentry.MAX_USERNAME_LENGTH)

    def test_impossible_leap_day_is_skipped(self):
        line = "Feb 29 10:00:00 host sshd[1]: Failed password for a from 10.0.0.1 port 1 ssh2"
        self.assertIsNone(parse_line(line, year=2025))
        self.assertIsNotNone(parse_line(line, year=2024))


class SyslogYearTests(unittest.TestCase):
    def parse_all(self, lines, **kwargs):
        parser = logsentry.LogParser("syslog", today=TODAY, **kwargs)
        return [parser.parse(f"{stamp} h sshd[1]: Failed password for a from 10.0.0.1 port 1 ssh2")
                for stamp in lines]

    def test_log_from_last_year_is_inferred(self):
        # Today is 29 Nov; "Dec 31" cannot be in the future, so it is last year.
        first, = self.parse_all(["Dec 31 23:59:59"])
        self.assertEqual(first.ts, logsentry._to_seconds(2025, 12, 31, 23, 59, 59))

    def test_year_rollover_keeps_time_increasing(self):
        a, b = self.parse_all(["Dec 31 23:59:59", "Jan  1 00:00:01"])
        self.assertEqual(b.ts - a.ts, 2)

    def test_late_straggler_does_not_jump_a_year_ahead(self):
        a, b, c = self.parse_all(["Dec 31 23:59:59", "Jan  1 00:00:01", "Dec 31 23:59:58"])
        self.assertLess(c.ts, b.ts)
        self.assertGreater(c.ts, b.ts - 10)

    def test_explicit_year_wins(self):
        first, = self.parse_all(["Jun 10 10:00:00"], year=2020)
        self.assertEqual(first.ts, logsentry._to_seconds(2020, 6, 10, 10, 0, 0))

    def test_rejected_line_does_not_move_the_clock(self):
        parser = logsentry.LogParser("syslog", year=2024, today=TODAY)
        parser.parse("Dec 31 23:59:59 h sshd[1]: Failed password for a from 10.0.0.1 port 1 ssh2")
        parser.parse("Jan  1 00:00:00 h CRON[1]: noise")           # not sshd
        event = parser.parse("Dec 31 23:59:59 h sshd[1]: Failed password for a from 10.0.0.1 port 1 ssh2")
        self.assertEqual(event.ts, logsentry._to_seconds(2024, 12, 31, 23, 59, 59))


class DuplicateFilterTests(unittest.TestCase):
    def test_notice_then_failed_line_counts_once(self):
        f = DuplicateFilter()
        self.assertTrue(f.accept(ev(0, "x", kind="invalid_user", notice=True)))
        self.assertFalse(f.accept(ev(0, "x", kind="invalid_user")))

    def test_following_attempts_on_same_connection_still_count(self):
        f = DuplicateFilter()
        f.accept(ev(0, "x", kind="invalid_user", notice=True))
        f.accept(ev(0, "x", kind="invalid_user"))                 # merged
        self.assertTrue(f.accept(ev(1, "x", kind="invalid_user")))  # 2nd password try

    def test_unmatched_notice_is_not_lost_and_expires(self):
        f = DuplicateFilter()
        self.assertTrue(f.accept(ev(0, "x", kind="invalid_user", notice=True)))
        self.assertTrue(f.accept(ev(60, "x", kind="invalid_user")))   # too late to merge

    def test_different_ip_or_user_is_not_merged(self):
        f = DuplicateFilter()
        f.accept(ev(0, "x", ip="10.0.0.1", kind="invalid_user", notice=True))
        self.assertTrue(f.accept(ev(0, "y", ip="10.0.0.1", kind="invalid_user")))
        self.assertTrue(f.accept(ev(0, "x", ip="10.0.0.2", kind="invalid_user")))


class DetectorTests(unittest.TestCase):
    def rules(self, events, **settings):
        return [a.rule for a in detect_anomalies(events, Thresholds(**settings))]

    def test_five_failures_in_two_minutes_is_brute_force(self):
        events = [ev(i * 20) for i in range(5)]
        self.assertEqual(self.rules(events, window_minutes=2, brute_force=5), ["BRUTE_FORCE"])

    def test_five_failures_spread_over_an_hour_is_not(self):
        events = [ev(i * 900) for i in range(5)]
        self.assertEqual(self.rules(events, window_minutes=2, brute_force=5), [])

    def test_window_edge_is_inclusive(self):
        events = [ev(0), ev(30), ev(60), ev(90), ev(120)]
        self.assertEqual(self.rules(events, window_minutes=2, brute_force=5), ["BRUTE_FORCE"])
        events = [ev(0), ev(30), ev(60), ev(90), ev(121)]
        self.assertEqual(self.rules(events, window_minutes=2, brute_force=5), [])

    def test_threshold_of_one_fires_immediately(self):
        self.assertEqual(self.rules([ev(0)], brute_force=1), ["BRUTE_FORCE"])

    def test_password_spray(self):
        events = [ev(i, user=f"u{i}", ip="203.0.113.5") for i in range(4)]
        self.assertEqual(self.rules(events, spray=4), ["PASSWORD_SPRAY"])

    def test_distributed_attack(self):
        events = [ev(i, user="root", ip=f"203.0.113.{i}") for i in range(4)]
        self.assertEqual(self.rules(events, distributed=4), ["DISTRIBUTED_ATTACK"])

    def test_username_enumeration_needs_invalid_users(self):
        invalid = [ev(i, user=f"u{i}", ip="198.51.100.7", kind="invalid_user") for i in range(4)]
        normal = [ev(i, user=f"u{i}", ip="198.51.100.7") for i in range(4)]
        self.assertIn("USERNAME_ENUMERATION", self.rules(invalid, enumeration=4))
        self.assertNotIn("USERNAME_ENUMERATION", self.rules(normal, enumeration=4))

    def test_success_after_failures_and_reset(self):
        events = [ev(0), ev(1), ev(2), ev(3, status="SUCCESS"),
                  ev(4, status="SUCCESS")]
        alerts = detect_anomalies(events, Thresholds(compromise=3, brute_force=50))
        self.assertEqual([a.rule for a in alerts], ["SUCCESS_AFTER_FAILURES"])

    def test_success_for_other_ip_is_not_a_compromise(self):
        events = [ev(0), ev(1), ev(2), ev(3, ip="10.9.9.9", status="SUCCESS")]
        self.assertEqual(self.rules(events, compromise=3, brute_force=50), [])

    def test_cooldown_suppresses_then_rearms(self):
        window = dict(window_minutes=1, brute_force=3)
        burst = [ev(t) for t in range(0, 30, 10)]                 # alert at t=20
        again_soon = [ev(t) for t in range(30, 60, 10)]            # inside cooldown
        later = [ev(t) for t in range(300, 330, 10)]               # new attack
        self.assertEqual(self.rules(burst + again_soon, **window), ["BRUTE_FORCE"])
        self.assertEqual(self.rules(burst + later, **window), ["BRUTE_FORCE"] * 2)

    def test_idle_state_is_swept(self):
        detector = Detector(Thresholds(window_minutes=1, brute_force=100,
                                       spray=100, distributed=100, enumeration=100))
        for i in range(500):
            detector.feed(ev(i % 50, user=f"u{i}", ip=f"10.0.{i // 250}.{i % 250}"))
        busy = detector.tracked_keys()
        detector.feed(ev(10_000))             # long quiet gap, then one event
        detector.feed(ev(10_100))
        self.assertGreater(busy, 1000)
        self.assertLess(detector.tracked_keys(), 20)

    def test_state_cap_prevents_unbounded_growth(self):
        with mock.patch.object(logsentry, "MAX_TRACKED_KEYS", 10):
            detector = Detector(Thresholds(window_minutes=60))
            for i in range(100):
                detector.feed(ev(i, user=f"u{i}", ip=f"10.0.0.{i}"))
            self.assertLessEqual(detector.tracked_keys(), 40)
            self.assertGreater(detector.untracked, 0)


class AnalyzerTests(unittest.TestCase):
    def analyzer(self, **kwargs):
        return Analyzer(Thresholds(window_minutes=2, brute_force=3), "syslog",
                        year=2026, **kwargs)

    LINE = "Nov 29 10:00:{:02d} h sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2"

    def test_line_accounting_always_adds_up(self):
        a = self.analyzer()
        for line in [self.LINE.format(0), "garbage", "",
                     "Nov 29 10:01:00 h sshd[1]: Invalid user zed from 198.51.100.1 port 9",
                     "Nov 29 10:01:00 h sshd[1]: Failed password for invalid user zed "
                     "from 198.51.100.1 port 9 ssh2"]:
            a.feed_line(line)
        s = a.summary()
        self.assertEqual(s["parsed_entries"] + s["merged_duplicate_lines"]
                         + s["skipped_lines"], s["total_lines"])
        self.assertEqual((s["merged_duplicate_lines"], s["skipped_lines"]), (1, 2))

    def test_out_of_order_lines_are_clamped_not_fatal(self):
        a = self.analyzer()
        for second in (30, 10, 20, 40):
            a.feed_line(self.LINE.format(second))
        self.assertEqual(a.summary()["out_of_order_lines"], 2)
        self.assertEqual([x.rule for x in a.alerts], ["BRUTE_FORCE"])

    def test_verbose_reports_parsed_and_skipped(self):
        messages = []
        a = self.analyzer(verbose=messages.append)
        a.feed_line(self.LINE.format(0))
        a.feed_line("\x1b[31mgarbage")
        self.assertTrue(messages[0].startswith("PARSED line 1"))
        self.assertTrue(messages[1].startswith("SKIPPED line 2"))
        self.assertNotIn("\x1b", messages[1])


class StatsTests(unittest.TestCase):
    def test_user_and_ip_reports(self):
        stats = Stats()
        for event in (ev(1, "sam", "10.0.0.1"), ev(2, "sam", "10.0.0.2", "SUCCESS"),
                      ev(3, "kim", "10.0.0.1")):
            stats.add(event)
        users = {row["user"]: row for row in stats.user_report()}
        self.assertEqual(users["sam"]["unique_ips"], 2)
        self.assertEqual(users["sam"]["success_rate"], 50.0)
        top = stats.failed_ip_report()[0]
        self.assertEqual((top["ip"], top["failed"], top["targeted_users"]),
                         ("10.0.0.1", 2, 2))

    def test_user_cap_keeps_global_totals(self):
        with mock.patch.object(logsentry, "MAX_TRACKED_KEYS", 3):
            stats = Stats()
            for i in range(10):
                stats.add(ev(i, user=f"u{i}", ip=f"10.0.0.{i}"))
        self.assertEqual(stats.parsed, 10)
        self.assertEqual(len(stats.user_report()), 3)
        self.assertEqual(stats.untracked, 7)


class OutputSafetyTests(unittest.TestCase):
    def test_terminal_escapes_and_bidi_are_neutralised(self):
        self.assertNotIn("\x1b", safe("\x1b[2Jroot"))
        self.assertNotIn("\u202e", safe("evil\u202egnp.exe"))
        self.assertEqual(len(safe("a" * 500, 10)), 10)

    def test_csv_formula_injection_is_neutralised(self):
        self.assertEqual(csv_safe("=HYPERLINK(\"http://x\")"), "'=HYPERLINK(\"http://x\")")
        self.assertEqual(csv_safe("+1"), "'+1")
        self.assertEqual(csv_safe("alice"), "alice")
        self.assertEqual(csv_safe(5), 5)


class ExportTests(unittest.TestCase):
    ALERT = logsentry.Alert("BRUTE_FORCE", "CRITICAL", "t1", "203.0.113.50",
                            "=cmd|' /C calc'!A0", 5, 2, "x")

    def test_alerts_csv_and_json(self):
        with tempfile.TemporaryDirectory() as directory:
            csv_path, json_path = export_alerts([self.ALERT], Path(directory) / "out")
            with csv_path.open(encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            data = json.loads(json_path.read_text(encoding="utf-8"))
            leftovers = list((Path(directory) / "out").glob("*.tmp"))
        self.assertEqual(list(rows[0]), list(logsentry.ALERT_COLUMNS))
        self.assertTrue(rows[0]["user"].startswith("'="))       # CSV-safe
        self.assertEqual(data[0]["user"], "=cmd|' /C calc'!A0")  # JSON untouched
        self.assertEqual((data[0]["rule"], data[0]["count"]), ("BRUTE_FORCE", 5))
        self.assertEqual(leftovers, [])

    def test_empty_alert_list_still_writes_headers(self):
        with tempfile.TemporaryDirectory() as directory:
            csv_path, json_path = export_alerts([], Path(directory))
            self.assertEqual(csv_path.read_text(encoding="utf-8").strip(),
                             ",".join(logsentry.ALERT_COLUMNS))
            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8")), [])

    def test_full_report_json_and_csv(self):
        result = {"summary": {"total_lines": 2}, "users": [], "failed_ips": [],
                  "alerts": [self.ALERT.as_dict()]}
        with tempfile.TemporaryDirectory() as directory:
            json_file, csv_file = Path(directory) / "r.json", Path(directory) / "r.csv"
            export_report(result, json_file, "json")
            export_report(result, csv_file, "csv")
            self.assertEqual(json.loads(json_file.read_text(encoding="utf-8"))["summary"]["total_lines"], 2)
            with csv_file.open(encoding="utf-8", newline="") as handle:
                kinds = [r["record_type"] for r in csv.DictReader(handle)]
        self.assertEqual(kinds, ["summary", "alert"])

    def test_resolve_export_format(self):
        self.assertEqual(resolve_export_format(Path("a.CSV"), None), "csv")
        self.assertEqual(resolve_export_format(Path("a"), "json"), "json")
        self.assertIsNone(resolve_export_format(None, None))
        with self.assertRaises(ValueError):
            resolve_export_format(Path("a.txt"), None)

    def test_multiple_scans_preserve_previous_alerts(self):
        with tempfile.TemporaryDirectory() as directory:
            output_dir = Path(directory) / "reports"
    
            first_csv, first_json = export_alerts([self.ALERT], output_dir)
            second_csv, second_json = export_alerts([], output_dir)
    
            self.assertNotEqual(first_csv, second_csv)
            self.assertNotEqual(first_json, second_json)
    
            self.assertTrue(first_csv.exists())
            self.assertTrue(first_json.exists())
            self.assertTrue(second_csv.exists())
            self.assertTrue(second_json.exists())
    
            self.assertEqual(len(list(output_dir.glob("alerts_*.csv"))), 2)
            self.assertEqual(len(list(output_dir.glob("alerts_*.json"))), 2)




class FollowTests(unittest.TestCase):
    def test_new_lines_are_delivered_and_partial_lines_wait(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("one\ntwo", encoding="utf-8")        # "two" is incomplete
            idle = []

            def stop():
                idle.append(1)
                return len(idle) >= 3

            def sleep(_):
                with path.open("a", encoding="utf-8") as handle:
                    handle.write("\nthree\n" if len(idle) == 1 else "")

            lines = list(follow_lines(path, from_start=True, should_stop=stop, sleep=sleep))
        self.assertEqual([x.strip() for x in lines], ["one", "two", "three"])

    def test_default_starts_at_end_of_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("old\n", encoding="utf-8")
            self.assertEqual(list(follow_lines(path, should_stop=lambda: True)), [])

    def test_truncation_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("a long first line\n", encoding="utf-8")
            calls = []

            def stop():
                calls.append(1)
                return len(calls) >= 3

            def sleep(_):
                path.write_text("new\n", encoding="utf-8")      # truncate + rewrite

            lines = list(follow_lines(path, from_start=True, should_stop=stop, sleep=sleep))
        self.assertEqual([x.strip() for x in lines], ["a long first line", "new"])


class CliTests(unittest.TestCase):
    SYSLOG = ("Nov 29 10:00:0{i} h sshd[1]: Failed password for root from "
              "203.0.113.5 port 1 ssh2\n")

    def write(self, directory, name="auth.log", text=None, data=None):
        path = Path(directory) / name
        if data is not None:
            path.write_bytes(data)
        else:
            path.write_text(text if text is not None
                            else "".join(self.SYSLOG.format(i=i) for i in range(6)),
                            encoding="utf-8")
        return str(path)

    def test_missing_empty_binary_and_directory_give_clean_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            cases = {
                str(Path(directory) / "nope.log"): "not found",
                self.write(directory, "empty.log", text=""): "empty",
                self.write(directory, "bin.log", data=b"\x00\x01\x02" * 50): "binary",
                directory: "not a regular file",
            }
            for target, message in cases.items():
                code, _, err = run_cli(target)
                self.assertEqual(code, 1, target)
                self.assertIn(message, err)
                self.assertNotIn("Traceback", err)

    def test_wrong_format_warns_with_hint(self):
        with tempfile.TemporaryDirectory() as directory:
            code, _, err = run_cli(self.write(directory), "--format", "project", "--color", "never")
        self.assertEqual(code, 0)
        self.assertIn("no SSH login events parsed", err)

    def test_invalid_arguments_are_rejected(self):
        for argv in (["--window-minutes", "0"], ["--spray-threshold", "x"],
                     ["--year", "1"], ["--from-start"], ["--follow", "-"],
                     ["--poll-interval", "0", "--follow"]):
            code, _, err = run_cli(*argv)
            self.assertEqual(code, 2, argv)

    def test_gzip_and_stdin_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            text = "".join(self.SYSLOG.format(i=i) for i in range(6))
            gz = Path(directory) / "auth.log.1.gz"
            gz.write_bytes(gzip.compress(text.encode()))
            args = ("--format", "syslog", "--year", "2026", "--window-minutes", "2",
                    "--brute-force-threshold", "5", "--json")
            code, out, _ = run_cli(str(gz), *args)
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["alerts"][0]["rule"], "BRUTE_FORCE")
            code, out, _ = run_cli("-", *args, stdin=text)
            self.assertEqual(json.loads(out)["summary"]["parsed_entries"], 6)

    def test_corrupt_gzip_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = Path(directory) / "bad.gz"
            bad.write_bytes(gzip.compress(b"x" * 1000)[:20])
            code, _, err = run_cli(str(bad))
        self.assertEqual(code, 1)
        self.assertNotIn("Traceback", err)

    def test_reports_and_exports_end_to_end(self):
        with tempfile.TemporaryDirectory() as directory:
            code, out, _ = run_cli(
                self.write(directory), "--format", "syslog", "--year", "2026",
                "--window-minutes", "2", "--brute-force-threshold", "5",
                "--color", "never", "--alerts-dir", str(Path(directory) / "r"),
                "--output", str(Path(directory) / "full.json"))
            self.assertEqual(code, 0)
            for text in ("Summary", "User analysis", "BRUTE_FORCE", "Alert summary",
                         "Saved alerts"):
                self.assertIn(text, out)
            reports_dir = Path(directory) / "r"

            self.assertEqual(len(list(reports_dir.glob("alerts_*.csv"))), 1)
            self.assertEqual(len(list(reports_dir.glob("alerts_*.json"))), 1)
            full = json.loads((Path(directory) / "full.json").read_text(encoding="utf-8"))
            self.assertEqual(full["alerts"][0]["ip"], "203.0.113.5")

    def test_hostile_username_never_reaches_the_terminal_raw(self):
        line = ("Nov 29 10:00:00 h sshd[1]: Failed password for invalid user "
                "\x1b[2Jroot from 203.0.113.5 port 1 ssh2\n")
        with tempfile.TemporaryDirectory() as directory:
            code, out, _ = run_cli(self.write(directory, text=line), "--format", "syslog",
                                   "--year", "2026", "--color", "never")
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", out)

    def test_sample_week2_demo_still_works(self):
        sample = Path(logsentry.__file__).with_name("sample_auth.log")
        code, out, _ = run_cli(str(sample), "--window-minutes", "2",
                               "--brute-force-threshold", "5", "--spray-threshold", "8",
                               "--distributed-threshold", "8", "--enumeration-threshold", "4",
                               "--color", "never")
        self.assertEqual(code, 0)
        self.assertIn("BRUTE_FORCE  ip=192.168.1.15 user=admin", out)
        self.assertIn("996 parsed + 0 merged + 4 skipped = 1000 total", out)


if __name__ == "__main__":
    unittest.main()