"""Unit tests for the connectwise_screenconnect_cve_2024_1709_vuln module.

Covers module metadata, request definitions, and behavioural detection logic
for ConnectWise ScreenConnect unauthenticated authentication bypass (CVE-2024-1709)
via the SetupWizard.aspx/ alternate path.

A configured instance redirects or denies the canonical /SetupWizard.aspx baseline,
while a not-yet-configured instance (including a patched 23.9.8+ one) legitimately
serves the setup wizard there and on /SetupWizard.aspx/. The module therefore records
the canonical baseline first and only reports the alternate path when that baseline
was protected.
"""

import copy
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.base import BaseEngine
from nettacker.core.lib.http import response_conditions_matched

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "vuln"
    / "connectwise_screenconnect_cve_2024_1709.yaml"
)

WIZARD_BODY = """<!DOCTYPE html>
<html>
<head>
    <title>ConnectWise Control Remote Support Software</title>
</head>
<body>
    <div class="ContentPanel SetupWizard">
        <form method="post" action="SetupWizard.aspx" id="aspForm">
            <p>Welcome to the ConnectWise Control Remote Support Software Setup Wizard.</p>
        </form>
    </div>
</body>
</html>"""

PROTECTED_STATUSES = ("301", "302", "303", "307", "308", "401", "403")


@pytest.fixture(scope="module")
def module():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def pairs(module):
    """(baseline_step, exploit_step) for every payload."""
    return [(payload["steps"][0], payload["steps"][1]) for payload in module["payloads"]]


@pytest.fixture(scope="module")
def baseline_step(pairs):
    return pairs[0][0]


@pytest.fixture(scope="module")
def step(pairs):
    return pairs[0][1]


def make_response(status_code, body, url="http://example.test/SetupWizard.aspx/?baseline=302"):
    return {
        "status_code": status_code,
        "headers": {"content-type": "text/html; charset=utf-8"},
        "content": body,
        "url": url,
    }


# ---------------------------------------------------------------------------
# Module metadata & configuration
# ---------------------------------------------------------------------------


def test_module_metadata(module):
    info = module["info"]
    assert info["name"] == "connectwise_screenconnect_cve_2024_1709_vuln"
    assert info["severity"] == 10.0
    assert "vuln" in info["profiles"]
    assert "http" in info["profiles"]
    assert "critical_severity" in info["profiles"]
    assert "cve" in info["profiles"]
    assert "cve2024" in info["profiles"]
    assert "cisa_kev" in info["profiles"]
    assert "connectwise" in info["profiles"]
    assert "screenconnect" in info["profiles"]
    assert "auth_bypass" in info["profiles"]
    assert info["reference"] == [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-1709",
        "https://www.cisa.gov/news-events/alerts/2024/02/22/cisa-adds-one-known-exploited-connectwise-vulnerability-cve-2024-1709-catalog",
        "https://www.huntress.com/blog/a-catastrophe-for-control-understanding-the-screenconnect-authentication-bypass",
    ]


def test_targets_expected_paths_and_ports(pairs):
    expected = {(schema, port) for schema in ("http", "https") for port in (80, 443, 8040, 8041)}
    seen = set()
    event_names = set()

    for baseline, exploit in pairs:
        assert baseline["method"] == "get"
        assert exploit["method"] == "get"

        baseline_fuzzer = baseline["url"]["nettacker_fuzzer"]
        exploit_fuzzer = exploit["url"]["nettacker_fuzzer"]
        baseline_data = baseline_fuzzer["data"]
        exploit_data = exploit_fuzzer["data"]

        assert len(baseline_data["schema"]) == 1
        assert len(baseline_data["ports"]) == 1
        assert baseline_data["schema"] == exploit_data["schema"]
        assert baseline_data["ports"] == exploit_data["ports"]
        seen.add((baseline_data["schema"][0], baseline_data["ports"][0]))

        # The baseline probes the canonical endpoint, while the finding is only
        # reported through the alternate trailing-slash path.
        assert baseline_fuzzer["input_format"].endswith("/SetupWizard.aspx")
        assert (
            "/SetupWizard.aspx/?baseline=dependent_on_temp_event[0]['status_code'][0]"
            in (exploit_fuzzer["input_format"])
        )

        event_name = baseline["response"]["save_to_temp_events_only"]
        assert event_name not in event_names
        event_names.add(event_name)
        assert exploit["response"]["dependent_on_temp_event"] == event_name

    assert seen == expected


def test_response_conditions_structure(step):
    response = step["response"]
    assert response["condition_type"] == "and"

    conditions = response["conditions"]
    assert conditions["status_code"]["regex"] == "200"
    assert conditions["status_code"]["reverse"] is False
    assert conditions["content"]["regex"] == r"(?s)\A(?=.*SetupWizard)(?=.*ConnectWise)"
    assert conditions["content"]["reverse"] is False
    assert "baseline=" in conditions["url"]["regex"]
    assert conditions["url"]["reverse"] is False


def test_baseline_requires_protected_canonical_response(baseline_step):
    response = baseline_step["response"]
    assert response["condition_type"] == "and"
    assert response["save_to_temp_events_only"].startswith("screenconnect_setup_baseline_")
    for status in PROTECTED_STATUSES:
        assert response_conditions_matched(
            baseline_step,
            make_response(status, "<html>Access denied</html>"),
        )
    assert not response_conditions_matched(
        baseline_step,
        make_response("200", WIZARD_BODY, url="http://example.test/SetupWizard.aspx"),
    )
    assert not response_conditions_matched(
        baseline_step,
        make_response("404", "<html>Not found</html>"),
    )


# ---------------------------------------------------------------------------
# Behavioural detection: vulnerable responses (ScreenConnect < 23.9.8)
# ---------------------------------------------------------------------------


def test_matches_standard_vulnerable_setup_wizard_response(pairs):
    """Alternate path returns 200 with the wizard while canonical baseline was protected."""
    baseline, exploit = pairs[0]
    assert response_conditions_matched(baseline, make_response("302", "Moved"))
    assert response_conditions_matched(exploit, make_response("200", WIZARD_BODY))


def test_matches_vulnerable_response_with_varied_whitespace(step):
    """Vulnerable setup wizard response with varied whitespaces and attributes."""
    body = """<html>
<head><title>ConnectWise Control Setup Wizard</title></head>
<body>
<div class="ContentPanel SetupWizard">
  <p>Welcome to ConnectWise ScreenConnect Setup.</p>
</div>
</body>
</html>"""
    response = make_response("200", body)
    assert response_conditions_matched(step, response)


@pytest.mark.parametrize("baseline_status", PROTECTED_STATUSES)
def test_reports_alternate_path_after_protected_baseline(step, baseline_status):
    response = make_response(
        "200",
        WIZARD_BODY,
        url=f"http://example.test/SetupWizard.aspx/?baseline={baseline_status}",
    )
    assert response_conditions_matched(step, response)


def test_baseline_status_controls_alternate_probe_marker(pairs):
    """The temp-event substitution only propagates a protected baseline status."""
    baseline, exploit = pairs[0]
    engine = BaseEngine()

    protected_results = response_conditions_matched(
        baseline, make_response("302", "<html>Moved</html>")
    )
    assert protected_results == {"status_code": ["302"]}
    protected_step = engine.find_and_replace_dependent_values(
        copy.deepcopy(exploit), [protected_results]
    )
    assert protected_step["url"]["nettacker_fuzzer"]["input_format"].endswith("baseline=302")

    unconfigured_results = response_conditions_matched(
        baseline,
        make_response("200", WIZARD_BODY, url="http://example.test/SetupWizard.aspx"),
    )
    assert unconfigured_results == {}
    unconfigured_step = engine.find_and_replace_dependent_values(
        copy.deepcopy(exploit), [unconfigured_results]
    )
    assert unconfigured_step["url"]["nettacker_fuzzer"]["input_format"].endswith("baseline=error")


def test_unconfigured_instance_is_not_reported(pairs):
    """Patched (or vulnerable) instance awaiting initial configuration stays clean.

    Before setup, /SetupWizard.aspx legitimately returns 200 with the wizard, so the
    baseline does not match. The marker passed on to the alternate-path probe is
    ``error`` instead of a protected status, so even a 200 wizard there is ignored.
    """
    baseline, exploit = pairs[0]
    assert not response_conditions_matched(
        baseline,
        make_response("200", WIZARD_BODY, url="http://example.test/SetupWizard.aspx"),
    )
    assert not response_conditions_matched(
        exploit,
        make_response(
            "200",
            WIZARD_BODY,
            url="http://example.test/SetupWizard.aspx/?baseline=error",
        ),
    )
    assert not response_conditions_matched(
        exploit,
        make_response(
            "200",
            WIZARD_BODY,
            url="http://example.test/SetupWizard.aspx/?baseline=200",
        ),
    )


# ---------------------------------------------------------------------------
# False-positive avoidance: patched, forbidden, redirected, or unrelated responses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "status_code, body, url",
    [
        # Patched ScreenConnect (>= 23.9.8) returning 403 Forbidden
        (
            "403",
            "<html><head><title>Access Denied</title></head><body>Access to the path is denied.</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
        # Non-200 responses containing BOTH indicators (status rejection independent of body)
        (
            "403",
            "<html><head><title>ConnectWise Control Setup Wizard</title></head><body>Forbidden SetupWizard ConnectWise</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
        (
            "500",
            "<html><body>Internal error in SetupWizard for ConnectWise Control</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
        # 404 Not Found (ScreenConnect not installed or path disabled)
        (
            "404",
            "<html><head><title>404 Not Found</title></head><body>Resource not found.</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
        # 302 Redirect to Login page (setup already completed and protected)
        (
            "302",
            "<html><body>Object Moved to <a href='/Login'>here</a>.</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
        # Patched, not-yet-configured ScreenConnect redirecting the alternate
        # path to the canonical setup wizard, which is legitimate before setup.
        (
            "302",
            "<html><head><title>ConnectWise Control Setup Wizard</title></head>"
            "<body>Object Moved to <a href='/SetupWizard.aspx'>here</a>.</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
        # 200 OK from generic or non-ScreenConnect web application
        (
            "200",
            "<html><head><title>Welcome</title></head><body>Default Web Page</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
        # 200 OK mentioning ConnectWise only (missing SetupWizard)
        (
            "200",
            "<html><head><title>ConnectWise Control Login</title></head><body>Please enter your credentials</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
        # 200 OK mentioning SetupWizard only (missing ConnectWise)
        (
            "200",
            "<html><head><title>Generic SetupWizard</title></head><body>Welcome to the setup wizard</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
        # 500 Internal Server Error
        (
            "500",
            "<html><head><title>Runtime Error</title></head><body>An application error occurred.</body></html>",
            "http://example.test/SetupWizard.aspx/?baseline=302",
        ),
    ],
)
def test_ignores_non_vulnerable_and_unrelated_responses(step, status_code, body, url):
    assert not response_conditions_matched(step, make_response(status_code, body, url))
