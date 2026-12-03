"""SSHole detection against OpenSSH 10.3p1 on Alpine 3.24."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.integration.common import run_scan

MODULE = "sshole_cve_2026_123158_vuln"


@pytest.mark.usefixtures("lab")
class TestSshole:
    def test_sshole_logs_in_as_locked_alpine_user(self, ssh_port: int, tmp_path: Path) -> None:
        """The module's 257-byte password authenticates the '*' account, not root."""
        findings = run_scan(MODULE, ssh_port, tmp_path)
        usernames = {finding["json_event"].get("username") for finding in findings}

        assert usernames == {"alpine"}
        assert all(len(finding["json_event"].get("password", "")) == 257 for finding in findings)

    def test_patched_openssh_is_not_reported(self, ssh_fixed_port: int, tmp_path: Path) -> None:
        """Alpine's patched OpenSSH 10.3_p1-r2 does not accept the sshole password."""
        findings = run_scan(MODULE, ssh_fixed_port, tmp_path, expect_findings=False)

        assert findings == []
