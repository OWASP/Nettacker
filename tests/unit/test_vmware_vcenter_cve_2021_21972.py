"""Behavioural tests for the vmware_vcenter_cve_2021_21972 module.

These load the shipped module definition and run its response conditions through
the real HTTP engine matcher (nettacker.core.lib.http.response_conditions_matched)
against synthetic responses, verifying that the detection matches an exposed
vulnerable vROps plugin and does not match patched or unrelated responses.

The markers the module keys on come from the public detection for this CVE (the
unauthenticated GET to the vROps plugin's getstatus endpoint returns HTTP 200,
sets the ``VSPHERE-UI-JSESSIONID`` cookie, and renders an "(Install|Config) Final
Progress" status page). The response bodies below are synthetic fixtures built to
exercise those three conditions; they are not captured from a live host.
"""

import copy
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "vuln"
    / "vmware_vcenter_cve_2021_21972.yaml"
)

# Synthetic 200 status page exposing the vulnerable plugin (marker + cookie).
VULNERABLE_BODY = (
    "<html><head><title>vSphere Client Plugin</title></head><body>"
    "<div id='status'>Install Final Progress</div>"
    "</body></html>"
)
VULNERABLE_HEADERS = {
    "Content-Type": "text/html;charset=UTF-8",
    "Set-Cookie": "VSPHERE-UI-JSESSIONID=1A2B3C4D5E6F; Path=/; Secure; HttpOnly",
}

# Patched/unrelated host: a generic 200 page with neither marker nor cookie.
BENIGN_BODY = "<html><head><title>vSphere</title></head><body>Not Found</body></html>"
BENIGN_HEADERS = {"Content-Type": "text/html;charset=UTF-8"}


@pytest.fixture(scope="module")
def module():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def step(module):
    return module["payloads"][0]["steps"][0]


def run_matcher(step, status_code, body, headers):
    """Run a response through the real HTTP matcher; truthy dict on match."""
    sub_step = {
        "response": {
            "condition_type": step["response"]["condition_type"],
            "conditions": copy.deepcopy(step["response"]["conditions"]),
        }
    }
    response = {
        "reason": "",
        "url": "",
        "status_code": str(status_code),
        "content": body,
        "headers": dict(headers),
        "responsetime": 0.1,
    }
    return response_conditions_matched(sub_step, response)


# ---------------------------------------------------------------------------
# Module metadata / structure
# ---------------------------------------------------------------------------


def test_module_metadata(module):
    info = module["info"]
    # ArgParser.load_modules derives the id as "<file stem>_<parent dir>".
    assert info["name"] == f"{MODULE_PATH.stem}_{MODULE_PATH.parent.name}"
    assert info["name"] == "vmware_vcenter_cve_2021_21972_vuln"
    assert info["severity"] == 9.8
    for profile in ("vuln", "http", "critical_severity", "cve", "cve2021", "cisa_kev", "vmware"):
        assert profile in info["profiles"]


def test_targets_getstatus_not_upload(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    paths = fuzzer["data"]["paths"]
    # Probe only the read-only status endpoint, never the file-upload endpoint.
    assert paths == ["ui/vropspluginui/rest/services/getstatus"]
    assert all("uploadova" not in p for p in paths)
    assert set(fuzzer["data"]["ports"]) == {80, 443}
    assert fuzzer["data"]["schema"] == ["https", "http"]


def test_probe_is_non_destructive(step):
    # GET, no request body -> nothing is uploaded or executed.
    assert step["method"] == "get"
    assert step.get("allow_redirects") is False
    assert "data" not in step
    assert "json" not in step


def test_condition_is_status_marker_and_cookie(step):
    conditions = step["response"]["conditions"]
    assert step["response"]["condition_type"] == "and"
    assert conditions["status_code"]["regex"] == "200"
    assert "Final Progress" in conditions["content"]["regex"]
    assert conditions["headers"]["Set-Cookie"]["regex"] == "VSPHERE-UI-JSESSIONID"


# ---------------------------------------------------------------------------
# Detection behaviour (real engine matcher against synthetic responses)
# ---------------------------------------------------------------------------


def test_matches_exposed_vulnerable_plugin(step):
    # 200 + status-page marker + vSphere UI cookie -> plugin is exposed.
    assert run_matcher(step, 200, VULNERABLE_BODY, VULNERABLE_HEADERS)


def test_does_not_match_benign_page(step):
    # 200 but no marker and no cookie -> all three "and" conditions can't hold.
    assert not run_matcher(step, 200, BENIGN_BODY, BENIGN_HEADERS)


def test_does_not_match_without_marker(step):
    # Cookie present but body lacks the status marker -> content gate holds.
    assert not run_matcher(step, 200, BENIGN_BODY, VULNERABLE_HEADERS)


def test_does_not_match_without_cookie(step):
    # Marker present but no vSphere UI cookie -> header gate holds.
    assert not run_matcher(step, 200, VULNERABLE_BODY, BENIGN_HEADERS)


def test_does_not_match_not_found(step):
    # Patched/removed plugin: 404 -> status gate holds even with marker + cookie.
    assert not run_matcher(step, 404, VULNERABLE_BODY, VULNERABLE_HEADERS)
