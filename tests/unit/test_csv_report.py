"""The CSV report must not gain a blank line between rows.

On Windows the default text mode translates the "\n" that csv.DictWriter
writes, so the file ends up with "\r\r\n". These tests pin the writer to the
line ending the csv module produces and nothing more.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from nettacker.core.graph import open_csv_append  # noqa: E402

ROWS = [
    {"scan_id": "a", "target": "127.0.0.1", "module_name": "port_scan"},
    {"scan_id": "b", "target": "127.0.0.1", "module_name": "port_scan"},
]


def write_rows(path: Path, rows: list[dict], header: bool) -> None:
    with open_csv_append(path) as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=list(rows[0]))
        if header:
            writer.writeheader()
        writer.writerows(rows)


def test_csv_has_one_line_ending_per_row(tmp_path: Path) -> None:
    report = tmp_path / "report.csv"
    write_rows(report, ROWS, header=True)
    data = report.read_bytes()

    assert b"\r\r\n" not in data
    assert data.count(b"\r\n") == len(ROWS) + 1


def test_appending_a_second_batch_keeps_the_rows_intact(tmp_path: Path) -> None:
    report = tmp_path / "report.csv"
    write_rows(report, ROWS, header=True)
    write_rows(report, ROWS, header=False)
    data = report.read_bytes()

    assert b"\r\r\n" not in data
    assert data.count(b"\r\n") == 2 * len(ROWS) + 1


def test_the_file_is_utf8(tmp_path: Path) -> None:
    report = tmp_path / "report.csv"
    with open_csv_append(report) as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=["target"])
        writer.writeheader()
        writer.writerow({"target": "قاهرة"})

    assert "قاهرة" in report.read_text(encoding="utf-8")
