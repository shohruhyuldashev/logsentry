"""Upload validation for the dashboard.

Uploaded logs are untrusted input: they may be huge, binary, mis-encoded, or a
compressed bomb.  This module turns every one of those cases into a clean,
user-facing :class:`UploadError` without ever executing the content.
"""

from __future__ import annotations

import gzip
import io
import zlib
from typing import Tuple

__all__ = [
    "MAX_DECOMPRESSED_BYTES",
    "MAX_UPLOAD_BYTES",
    "UploadError",
    "decode_upload",
    "split_log_lines",
]

MAX_UPLOAD_BYTES = 10 * 1024 * 1024          # 10 MiB of raw upload
MAX_DECOMPRESSED_BYTES = 100 * 1024 * 1024   # 100 MiB after gunzip (bomb guard)


class UploadError(Exception):
    """A clean, user-facing upload problem (no traceback expected)."""


def decode_upload(name: str, raw: bytes) -> str:
    """Validate *raw* bytes and return them decoded as text.

    Raises :class:`UploadError` for files that are too large, are binary, are
    not valid UTF-8/latin-1 text, or are a corrupt / over-expanding gzip
    archive.
    """
    if len(raw) > MAX_UPLOAD_BYTES:
        raise UploadError(
            f"This file is {len(raw) / (1024 * 1024):.1f} MiB — too large. "
            f"The dashboard accepts files up to {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB."
        )
    if not raw:
        raise UploadError("The uploaded file is empty.")

    if name.lower().endswith(".gz") or raw[:2] == b"\x1f\x8b":
        raw = _decompress_gzip(raw)

    return _decode_text(raw)


def _decompress_gzip(raw: bytes) -> bytes:
    """Gunzip *raw* with a hard cap on the decompressed size."""
    out = io.BytesIO()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                if out.tell() > MAX_DECOMPRESSED_BYTES:
                    raise UploadError(
                        "This archive expands beyond the 100 MiB safety limit and "
                        "was rejected to protect memory."
                    )
    except UploadError:
        raise
    except (OSError, EOFError, zlib.error) as exc:
        raise UploadError(f"Unable to read this file as a valid gzip archive: {exc}") from exc
    return out.getvalue()


def _decode_text(raw: bytes) -> str:
    """Decode *raw* as text, rejecting binary content."""
    if b"\x00" in raw:
        raise UploadError(
            "This file looks like binary data, not a text log. "
            "It was not analysed."
        )
    for encoding in ("utf-8-sig", "utf-8"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    # latin-1 decodes any byte sequence; re-check so embedded NULs still count
    # as binary rather than being silently accepted.
    text = raw.decode("latin-1")
    if "\x00" in text:
        raise UploadError(
            "This file looks like binary data, not a text log. "
            "It was not analysed."
        )
    return text


def split_log_lines(text: str) -> Tuple[list, bool]:
    """Split decoded text into lines; return ``(lines, has_entries)``."""
    lines = text.splitlines()
    has_entries = any(line.strip() for line in lines)
    return lines, has_entries
