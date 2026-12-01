"""Dashboard integration tests; run from the repository root."""
import unittest
from datetime import date
from pathlib import Path

from dashboard_utils import failed_logins_by_minute
from logsentry import Analyzer, Thresholds


ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "sample_syslog_auth.log"


class DashboardIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.lines = SAMPLE.read_text(encoding="utf-8").splitlines()

    def test_sample_contains_all_five_detection_scenarios(self):
        analyzer = Analyzer(
            Thresholds(window_minutes=2, brute_force=5, spray=6,
                       distributed=6, enumeration=5, compromise=3),
            log_format="syslog", year=2026, today=date(2026, 12, 1),
        )
        for line in self.lines:
            analyzer.feed_line(line)
        result = analyzer.result()
        rules = {row["rule"] for row in result["alerts"]}
        self.assertTrue({
            "BRUTE_FORCE", "PASSWORD_SPRAY", "DISTRIBUTED_ATTACK",
            "USERNAME_ENUMERATION", "SUCCESS_AFTER_FAILURES",
        }.issubset(rules))
        summary = result["summary"]
        self.assertEqual(
            summary["total_lines"], summary["parsed_entries"]
            + summary["merged_duplicate_lines"] + summary["skipped_lines"],
        )

    def test_timeline_deduplicates_invalid_user_notice_pairs(self):
        rows = failed_logins_by_minute(self.lines, log_format="syslog", year=2026)
        self.assertTrue(rows)
        # Five invalid usernames are represented by ten sshd lines, but only
        # five failed attempts should be reflected in the 09:10 minute bucket.
        matching = [count for label, count in rows if label.endswith("09:10")]
        self.assertEqual(matching, [5])

    def test_empty_input_returns_empty_timeline(self):
        self.assertEqual(failed_logins_by_minute([], log_format="auto"), [])


if __name__ == "__main__":
    unittest.main()
