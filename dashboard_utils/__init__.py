"""Pure-logic helpers for the LogSentry Week 4 dashboard.

No Streamlit imports live here: everything in this package is plain Python so
it can be unit-tested directly and reused by the CLI or future frontends.
"""

from .data_processing import (
    alerts_frame,
    analyze_lines,
    first_seen,
    last_seen,
    unique_accounts,
    unique_source_ips,
)
from .exports import (
    alerts_frame_to_csv_bytes,
    alerts_frame_to_json_bytes,
    spreadsheet_safe_frame,
    summary_to_json_bytes,
)
from .ip_classifier import CLASSIFICATION_ORDER, IP_FAMILIES, classify_ip
from .report_generator import build_incident_report
from .risk import RISK_LABELS, RISK_ORDER, risk_level
from .timeline import (
    GRANULARITIES,
    aggregate_timeline,
    aggregate_values,
    choose_granularity_seconds,
    failed_logins_by_minute,
    ts_to_datetime,
)
from .validation import (
    MAX_DECOMPRESSED_BYTES,
    MAX_UPLOAD_BYTES,
    UploadError,
    decode_upload,
    split_log_lines,
)

__all__ = [
    "CLASSIFICATION_ORDER",
    "GRANULARITIES",
    "IP_FAMILIES",
    "MAX_DECOMPRESSED_BYTES",
    "MAX_UPLOAD_BYTES",
    "RISK_LABELS",
    "RISK_ORDER",
    "UploadError",
    "aggregate_timeline",
    "aggregate_values",
    "alerts_frame",
    "alerts_frame_to_csv_bytes",
    "alerts_frame_to_json_bytes",
    "analyze_lines",
    "build_incident_report",
    "choose_granularity_seconds",
    "classify_ip",
    "decode_upload",
    "failed_logins_by_minute",
    "first_seen",
    "last_seen",
    "risk_level",
    "split_log_lines",
    "spreadsheet_safe_frame",
    "summary_to_json_bytes",
    "ts_to_datetime",
    "unique_accounts",
    "unique_source_ips",
]
