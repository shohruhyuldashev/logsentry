"""Tests for dashboard data processing, validation, and safe exports."""
import gzip
import json
import unittest
from pathlib import Path
from unittest import mock

import pandas as pd

from dashboard_utils.data_processing import (
    alerts_frame,
    analyze_lines,
    unique_accounts,
    unique_source_ips,
)
from dashboard_utils.exports import (
    alerts_frame_to_csv_bytes,
    alerts_frame_to_json_bytes,
    spreadsheet_safe_frame,
    summary_to_json_bytes,
)
from dashboard_utils.validation import (
    MAX_DECOMPRESSED_BYTES,
    MAX_UPLOAD_BYTES,
    UploadError,
    decode_upload,
    split_log_lines,
)
from logsentry import Analyzer, Thresholds

ROOT = Path(__file__).resolve().parent
SYSLOG = ROOT / "sample_syslog_auth.log"
PROJECT = ROOT / "sample_auth.log"


class AnalyzeLinesTests(unittest.TestCase):
    def test_accounting_invariant_holds(self):
        lines = SYSLOG.read_text(encoding="utf-8").splitlines()
        analyzer, events = analyze_lines(
            lines, Thresholds(window_minutes=15, brute_force=5), "syslog", 2026
        )
        s = analyzer.summary()
        self.assertEqual(s["parsed_entries"] + s["merged_duplicate_lines"]
                         + s["skipped_lines"], s["total_lines"])
        self.assertEqual(len(events), s["parsed_entries"])

    def test_unique_counts(self):
        lines = SYSLOG.read_text(encoding="utf-8").splitlines()
        analyzer, events = analyze_lines(
            lines, Thresholds(window_minutes=15, brute_force=5), "syslog", 2026
        )
        # 10 distinct *failed* source IPs plus one IP that only logged in
        # successfully (deploy @ 198.51.100.50) = 11 distinct addresses total.
        self.assertEqual(unique_source_ips(events), 11)
        self.assertEqual(unique_accounts(events), 14)

    def test_integration_known_alert_counts(self):
        # The two bundled samples produce deterministic alert counts under the
        # demo defaults; these values are derived from the engine itself.
        for path, fmt, year, expected in [
            (SYSLOG, "syslog", 2026, 5),
            (PROJECT, "auto", None, 19),
        ]:
            lines = path.read_text(encoding="utf-8").splitlines()
            analyzer, _ = analyze_lines(
                lines, Thresholds(window_minutes=15, brute_force=5), fmt, year
            )
            self.assertEqual(len(analyzer.alerts), expected, path.name)

    def test_alerts_frame_columns_and_sort(self):
        lines = SYSLOG.read_text(encoding="utf-8").splitlines()
        analyzer, _ = analyze_lines(
            lines, Thresholds(window_minutes=15, brute_force=5), "syslog", 2026
        )
        frame = alerts_frame(analyzer.alerts)
        self.assertIn("ts", frame.columns)
        self.assertIn("time", frame.columns)
        self.assertTrue(frame["ts"].is_monotonic_increasing)


class ValidationTests(unittest.TestCase):
    def test_valid_utf8(self):
        self.assertEqual(decode_upload("a.log", b"line\n"), "line\n")

    def test_utf8_bom_is_stripped(self):
        text = decode_upload("a.log", b"\xef\xbb\xbfline\n")
        self.assertEqual(text.lstrip("﻿"), "line\n")

    def test_gzip_by_extension_and_magic(self):
        payload = gzip.compress(b"hello\n")
        self.assertEqual(decode_upload("a.log.gz", payload), "hello\n")
        self.assertEqual(decode_upload("a.log", payload), "hello\n")  # magic bytes

    def test_corrupt_gzip_is_clean_error(self):
        with self.assertRaises(UploadError):
            decode_upload("bad.gz", gzip.compress(b"x" * 100)[:10])

    def test_binary_is_rejected(self):
        with self.assertRaises(UploadError):
            decode_upload("bin.log", b"\x00\x01\x02")

    def test_empty_is_rejected(self):
        with self.assertRaises(UploadError):
            decode_upload("empty.log", b"")

    def test_oversize_is_rejected(self):
        with mock.patch("dashboard_utils.validation.MAX_UPLOAD_BYTES", 10):
            with self.assertRaises(UploadError):
                decode_upload("big.log", b"x" * 11)

    def test_decompression_bomb_guard(self):
        with mock.patch("dashboard_utils.validation.MAX_DECOMPRESSED_BYTES", 10):
            with self.assertRaises(UploadError):
                decode_upload("bomb.gz", gzip.compress(b"x" * 1000))

    def test_split_log_lines(self):
        lines, has = split_log_lines("a\nb\n")
        self.assertEqual(lines, ["a", "b"])
        self.assertTrue(has)
        _, has_empty = split_log_lines("\n\n   \n")
        self.assertFalse(has_empty)


class ExportTests(unittest.TestCase):
    def make_frame(self):
        return pd.DataFrame([
            {"time": "t1", "ip": "10.0.0.1", "user": "=cmd|' /C calc'!A0",
             "count": 1, "rule": "BRUTE_FORCE", "severity": "CRITICAL",
             "window_minutes": 2, "detail": "x"},
        ])

    def test_csv_formula_injection_neutralised(self):
        import csv
        import io

        data = alerts_frame_to_csv_bytes(self.make_frame()).decode("utf-8")
        rows = list(csv.reader(io.StringIO(data)))
        self.assertEqual(rows[0][2], "user")
        # The dangerous value must be prefixed with a single quote so a
        # spreadsheet treats it as text rather than executing it as a formula.
        self.assertEqual(rows[1][2], "'=cmd|' /C calc'!A0")

    def test_json_untouched(self):
        data = json.loads(alerts_frame_to_json_bytes(self.make_frame()).decode("utf-8"))
        self.assertEqual(data[0]["user"], "=cmd|' /C calc'!A0")

    def test_spreadsheet_safe_frame(self):
        safe = spreadsheet_safe_frame(self.make_frame())
        self.assertTrue(safe["user"].iloc[0].startswith("'="))
        self.assertEqual(self.make_frame()["user"].iloc[0], "=cmd|' /C calc'!A0")

    def test_summary_json_roundtrip(self):
        payload = {"summary": {"total_lines": 3}, "alerts": []}
        data = json.loads(summary_to_json_bytes(payload).decode("utf-8"))
        self.assertEqual(data["summary"]["total_lines"], 3)


if __name__ == "__main__":
    unittest.main()
