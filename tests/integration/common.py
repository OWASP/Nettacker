"""Helpers for scans against the local integration lab."""

from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

logger = logging.getLogger(__name__)

HOST = "127.0.0.1"
SCAN_TIMEOUT_SECONDS = 180


def target_port(env_name: str, default: int) -> int:
    """Host port published by docker compose, overridable for local conflicts.

    An unset or empty variable uses ``default``, matching Compose ``${VAR:-default}``.
    """
    return int(os.environ.get(env_name) or default)


def wait_for_port(port: int, timeout: float = 90) -> None:
    """Block until the lab service accepts TCP connections."""
    logger.info("waiting for %s:%s", HOST, port)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=2):
                return
        except OSError:
            time.sleep(1)
    pytest.fail(
        f"{HOST}:{port} did not accept connections within {timeout:.0f}s. "
        "Start the lab with `make test-integration` or "
        "`docker compose -f tests/integration/docker-compose.yml up -d --build --wait`."
    )


def run_scan(module: str, port: int, workdir: Path, *, expect_findings: bool = True) -> list[dict]:
    """Run one module against the lab and return findings for that module.

    The scan uses its own working directory so the sqlite database and results
    stay out of the repository tree. Patched targets pass ``expect_findings=False``
    and get an empty list when the report has no events.
    """
    nettacker = shutil.which("nettacker")
    if nettacker is None:
        pytest.fail("nettacker is not on PATH; run this suite with `poetry run pytest`")

    report_path = workdir / "out.json"
    command = [
        nettacker,
        "-i",
        HOST,
        "-m",
        module,
        "-g",
        str(port),
        "-d",
        "-t",
        "4",
        "-T",
        "10",
        "-o",
        str(report_path),
    ]
    logger.info("running %s", " ".join(command))
    completed = subprocess.run(
        command,
        cwd=workdir,
        capture_output=True,
        text=True,
        timeout=SCAN_TIMEOUT_SECONDS,
        check=False,
    )
    output = f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
    if completed.returncode != 0:
        pytest.fail(f"nettacker exited {completed.returncode}\n{output}")
    raw_report = report_path.read_text(encoding="utf-8").strip() if report_path.is_file() else ""
    if not raw_report:
        if expect_findings:
            pytest.fail(f"nettacker reported no findings for {module}\n{output}")
        return []

    findings = json.loads(raw_report)
    return [item for item in findings if item.get("module_name") == module]
