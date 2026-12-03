"""Apache Struts 2.3.30 Jakarta multipart RCE (CVE-2017-5638)."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.integration.common import run_scan

MODULE = "apache_struts_vuln"


@pytest.mark.usefixtures("lab")
class TestApacheStruts:
    def test_struts_content_type_injection_is_reported(
        self, struts_port: int, tmp_path: Path
    ) -> None:
        """A Struts 2.3.30 server produces a finding for this module."""
        findings = run_scan(MODULE, struts_port, tmp_path)

        assert findings
        assert all(finding["module_name"] == MODULE for finding in findings)

    def test_patched_struts_is_not_reported(self, struts_fixed_port: int, tmp_path: Path) -> None:
        """Struts 2.3.32 does not apply the S2-045 Content-Type payload."""
        findings = run_scan(MODULE, struts_fixed_port, tmp_path, expect_findings=False)

        assert findings == []
