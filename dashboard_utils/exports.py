"""Security-safe export helpers for the dashboard.

CSV is a spreadsheet format, so text cells are neutralised against formula
injection (a cell starting with ``= + - @`` would otherwise execute when the
analyst opens the file in Excel/LibreOffice).  JSON is *not* a spreadsheet
format, so the same values are exported untouched.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, Mapping

import pandas as pd

from logsentry import csv_safe

__all__ = [
    "alerts_frame_to_csv_bytes",
    "alerts_frame_to_json_bytes",
    "spreadsheet_safe_frame",
    "summary_to_json_bytes",
]

_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def spreadsheet_safe_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Return a copy whose text cells are safe from spreadsheet formula injection."""
    safe = frame.copy()
    for column in safe.columns:
        if pd.api.types.is_string_dtype(safe[column].dtype):
            safe[column] = safe[column].map(
                lambda value: ("'" + value)
                if isinstance(value, str) and value.startswith(_DANGEROUS_PREFIXES)
                else value
            )
    return safe


def alerts_frame_to_csv_bytes(alerts: pd.DataFrame) -> bytes:
    """Export an alerts DataFrame as formula-injection-safe CSV bytes."""
    return spreadsheet_safe_frame(alerts).to_csv(index=False).encode("utf-8")


def alerts_frame_to_json_bytes(alerts: pd.DataFrame) -> bytes:
    """Export an alerts DataFrame as JSON bytes (values left untouched)."""
    return alerts.to_json(orient="records", indent=2).encode("utf-8")


def summary_to_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize a dict (analysis summary / full result) as indented JSON bytes."""
    return (json.dumps(payload, indent=2, default=str) + "\n").encode("utf-8")
