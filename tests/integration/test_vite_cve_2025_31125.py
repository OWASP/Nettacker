"""Vite 6.2.2 dev server file disclosure (CVE-2025-31125)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.integration.common import run_scan

MODULE = "vite_cve_2025_31125_vuln"


@pytest.mark.usefixtures("lab")
class TestViteDevServer:
    def test_vite_file_disclosure_is_reported(self, vite_port: int, tmp_path: Path) -> None:
        """A network-exposed Vite 6.2.2 dev server produces a finding for this module."""
        findings = run_scan(MODULE, vite_port, tmp_path)

        assert findings
        assert all(finding["module_name"] == MODULE for finding in findings)

    def test_patched_vite_is_not_reported(self, vite_fixed_port: int, tmp_path: Path) -> None:
        """Vite 6.2.4 does not disclose files through the CVE-2025-31125 probe."""
        findings = run_scan(MODULE, vite_fixed_port, tmp_path, expect_findings=False)

        assert findings == []
