"""CSV streaming helper with spreadsheet-formula injection protection."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable, Iterator
from typing import Any

DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_value(value: Any) -> str:
    """Neutralise values that a spreadsheet would interpret as a formula."""
    if value is None:
        return ""
    text = str(value)
    if text and text.startswith(DANGEROUS_PREFIXES):
        return "'" + text
    return text


def iter_csv(rows: Iterable[dict[str, Any]], columns: list[str]) -> Iterator[str]:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(columns)
    yield buffer.getvalue()
    buffer.seek(0)
    buffer.truncate(0)
    for row in rows:
        writer.writerow([sanitize_csv_value(row.get(column)) for column in columns])
        yield buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)
