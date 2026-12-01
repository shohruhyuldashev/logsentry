"""Tests for the dynamic incident-report generator."""
import unittest
from datetime import date
from pathlib import Path

from dashboard_utils.report_generator import build_incident_report
from logsentry import Analyzer, Thresholds

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "sample_syslog_auth.log"


def analyze(path, **kwargs):
    thresholds = Thresholds(window_minutes=15, brute_force=5, spray=6,
                            distributed=6, enumeration=5, compromise=3)
    analyzer = Analyzer(thresholds, log_format="syslog", year=2026)
    for line in path.read_text(encoding="utf-8").splitlines():
        analyzer.feed_line(line)
    return analyzer


def meta(**overrides):
    base = {
        "filename": "sample_syslog_auth.log",
        "log_format": "syslog",
        "year": 2026,
        "analyzed_at": "2026-12-01 23:00:00",
        "thresholds": {"window_minutes": 15, "brute_force": 5, "spray": 6,
                       "distributed": 6, "enumeration": 5, "compromise": 3},
    }
    base.update(overrides)
    return base


class IncidentReportTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = analyze(SAMPLE)
        self.result = self.analyzer.result()
        self.events = []
        # Re-run with callback to collect accepted events.
        thr = Thresholds(window_minutes=15, brute_force=5, spray=6,
                         distributed=6, enumeration=5, compromise=3)
        a = Analyzer(thr, log_format="syslog", year=2026, on_event=self.events.append)
        for line in SAMPLE.read_text(encoding="utf-8").splitlines():
            a.feed_line(line)

    def test_report_contains_all_nine_sections(self):
        md = build_incident_report(self.result, self.events, meta())
        for n in range(1, 10):
            self.assertIn(f"## {n}.", md, f"missing section {n}")

    def test_report_mentions_all_five_detection_rules(self):
        md = build_incident_report(self.result, self.events, meta())
        for rule in ("BRUTE_FORCE", "PASSWORD_SPRAY", "DISTRIBUTED_ATTACK",
                     "USERNAME_ENUMERATION", "SUCCESS_AFTER_FAILURES"):
            self.assertIn(rule, md)

    def test_report_findings_match_alert_count(self):
        # Each fired rule gets exactly one finding row.
        md = build_incident_report(self.result, self.events, meta())
        self.assertIn(f"{len(self.result['alerts'])} alert", md)

    def test_report_has_at_least_five_recommendations(self):
        md = build_incident_report(self.result, self.events, meta())
        # Every recommendation is introduced with a numbered bold heading.
        recs = [line for line in md.splitlines() if line.startswith("**") and line[2].isdigit()]
        self.assertGreaterEqual(len(recs), 5)

    def test_report_states_limitations(self):
        md = build_incident_report(self.result, self.events, meta())
        self.assertIn("synthetic", md.lower())
        self.assertIn("do not prove compromise", md.lower() or md)

    def test_report_does_not_fabricate_compromise(self):
        md = build_incident_report(self.result, self.events, meta())
        self.assertIn("not proof of compromise", md)
        self.assertIn("not automatic proof of compromise", md)

    def test_accounting_invariant_is_reported(self):
        md = build_incident_report(self.result, self.events, meta())
        s = self.result["summary"]
        self.assertIn(f"{s['parsed_entries']} parsed + {s['merged_duplicate_lines']} "
                      f"merged + {s['skipped_lines']} skipped = {s['total_lines']} total", md)

    def test_pipe_and_newline_are_escaped_in_cells(self):
        # A hostile username/ip must not break the Markdown table.
        hostile = {
            "summary": {"total_lines": 1, "parsed_entries": 1, "successful_logins": 0,
                        "failed_logins": 1, "invalid_user_events": 0, "skipped_lines": 0,
                        "merged_duplicate_lines": 0, "out_of_order_lines": 0,
                        "untracked_events": 0},
            "alerts": [{"time": "t", "rule": "BRUTE_FORCE", "severity": "CRITICAL",
                        "ip": "10.0.0.1", "user": "evil|user\nrm", "count": 1,
                        "window_minutes": 15, "detail": "x"}],
            "failed_ips": [], "users": [],
        }
        md = build_incident_report(hostile, [], meta())
        self.assertNotIn("|user\n", md)
        self.assertIn("evil\\|user", md)

    def test_empty_result_reports_no_findings(self):
        empty = {
            "summary": {"total_lines": 0, "parsed_entries": 0, "successful_logins": 0,
                        "failed_logins": 0, "invalid_user_events": 0, "skipped_lines": 0,
                        "merged_duplicate_lines": 0, "out_of_order_lines": 0,
                        "untracked_events": 0},
            "alerts": [], "failed_ips": [], "users": [],
        }
        md = build_incident_report(empty, [], meta())
        self.assertIn("No SSH authentication events were parsed", md)
        self.assertIn("No findings met the configured detection thresholds", md)


if __name__ == "__main__":
    unittest.main()
