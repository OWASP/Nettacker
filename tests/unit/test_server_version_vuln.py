"""Tests for the server_version_vuln module's default ports and header matching."""

import pytest

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader


@pytest.fixture(scope="module")
def step():
    content = TemplateLoader("server_version_vuln", {"target": "t", "user_agent": "UA"}).load()
    return content["payloads"][0]["steps"][0]


def test_default_ports(step):
    assert step["url"]["nettacker_fuzzer"]["data"]["ports"] == [80, 443, 8080, 8081]


@pytest.mark.parametrize(
    "banner",
    [
        # Observed from sonatype/nexus3 on port 8081.
        "Nexus/3.98.3-01 (COMMUNITY)",
        # Observed from php:8.1-apache configured to listen on port 8080.
        "Apache/2.4.65 (Debian)",
    ],
)
def test_reports_version_in_server_header(step, banner):
    result = response_conditions_matched(step, {"headers": {"Server": banner}})
    assert result["headers"]["server"]


@pytest.mark.parametrize("headers", [{}, {"Server": "nginx"}])
def test_ignores_missing_or_versionless_server_header(step, headers):
    assert not response_conditions_matched(step, {"headers": headers})
