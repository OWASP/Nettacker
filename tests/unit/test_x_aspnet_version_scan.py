"""Tests for the x_aspnet_version_scan HTTP response matcher."""

import pytest

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader


@pytest.fixture(scope="module")
def step():
    inputs = {"target": "example.test", "user_agent": "UA"}
    module = TemplateLoader("x_aspnet_version_scan", inputs).load()
    return module["payloads"][0]["steps"][0]


def test_reports_only_aspnet_version_on_404(step):
    response = {
        "status_code": "404",
        "headers": {
            "Server": "Microsoft-IIS/8.5",
            "X-AspNet-Version": "4.0.30319",
            "X-Powered-By": "ASP.NET",
        },
    }
    assert response_conditions_matched(step, response)["log"] == "4.0.30319"


@pytest.mark.parametrize(
    "header, value, expected",
    [
        ("x-aspnet-version", "2.0.50727", "2.0.50727"),
        ("X-ASPNET-VERSION", " 4.0.30319.0\t", "4.0.30319.0"),
        ("X-AspNet-Version", "4.0", "4.0"),
    ],
)
def test_logs_dotted_version_regardless_of_header_case(step, header, value, expected):
    response = {"status_code": "200", "headers": {header: value}}
    assert response_conditions_matched(step, response)["log"] == expected


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Server": "Microsoft-IIS/8.5", "X-Powered-By": "ASP.NET", "X-AspNetMvc-Version": "5.2"},
        {"X-AspNet-Version": ""},
        {"X-AspNet-Version": "4"},
        {"X-AspNet-Version": "4..30319"},
        {"X-AspNet-Version": "4.0.30319-beta"},
        {"X-AspNet-Version": "1.2.3.4.5"},
    ],
)
def test_ignores_missing_or_invalid_version(step, headers):
    assert not response_conditions_matched(step, {"status_code": "200", "headers": headers})
