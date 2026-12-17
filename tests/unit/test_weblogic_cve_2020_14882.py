"""Behavioural tests for the weblogic_cve_2020_14882 module.

These load the shipped module definition and run its response conditions through
the real HTTP engine matcher (nettacker.core.lib.http.response_conditions_matched)
against response bodies captured from a live vulnerable target.

The fixtures are verbatim excerpts of responses observed on the vulhub lab
``weblogic/CVE-2020-14882`` (Oracle WebLogic Server 12.2.1.3.0) on 2026-11-28:

- VULNERABLE_BODY: the unauthenticated 200 response from
  ``/console/css/%252e%252e%252fconsolejndi.portal`` (the auth bypass reaching the
  console JNDI viewer).
- LOGIN_BODY: the 200 login page an unauthenticated non-bypass request lands on;
  a patched host sends the bypass here too. It has no JNDI-viewer markers.
- AUTH_REDIRECT: the 302 an unauthenticated request receives before the login
  page.

The module keys on HTTP 200 plus a console JNDI-viewer content marker, so the
login page (200, no marker) and the redirect (302) must not match.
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
    / "weblogic_cve_2020_14882.yaml"
)

# Verbatim strings from the vulhub 12.2.1.3.0 consolejndi.portal 200 response.
VULNERABLE_BODY = (
    '<html lang="en-US"><head>'
    "<title>JNDI Home - WLS Console JNDI Viewer</title></head><body>"
    '<span id="product-brand-name">WebLogic Server</span>'
    '<span id="product-name">Administration Console 12c</span>'
    "<h2>JNDI Tree Structure</h2>"
    '<p id="footerVersion">WebLogic Server Version: 12.2.1.3.0</p>'
    "</body></html>"
)

# Verbatim strings from the vulhub login page (HTTP 200, no bypass).
LOGIN_BODY = (
    "<html><head>"
    "<title>Oracle WebLogic Server Administration Console</title></head><body>"
    '<form action="/console/j_security_check" method="post">'
    '<a href="/console/login/LoginForm.jsp">Log in</a>'
    "</form></body></html>"
)

# Real 302 the unauthenticated request receives (Location -> LoginForm.jsp).
AUTH_REDIRECT_BODY = (
    "<html><head><title>302 Moved Temporarily</title></head>"
    "<body><h1>302 Moved Temporarily</h1></body></html>"
)


@pytest.fixture(scope="module")
def module():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def step(module):
    return module["payloads"][0]["steps"][0]


def run_matcher(step, status_code, body):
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
        "headers": {},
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
    assert info["name"] == "weblogic_cve_2020_14882_vuln"
    assert info["severity"] == 9.8
    for profile in ("vuln", "http", "critical_severity", "cve", "cve2020", "cisa_kev", "weblogic"):
        assert profile in info["profiles"]


def test_targets_consolejndi_bypass(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    paths = fuzzer["data"]["paths"]
    assert all(p.endswith("consolejndi.portal") for p in paths)
    assert all("%252e%252e%252f" in p for p in paths)
    # WebLogic AS default admin ports; both are in modules/scan/port.yaml.
    assert set(fuzzer["data"]["ports"]) == {7001, 7002}
    assert fuzzer["data"]["schema"] == ["http", "https"]


def test_probe_is_non_destructive(step):
    # GET, no request body -> nothing is uploaded or executed; 14883 not chained.
    assert step["method"] == "get"
    assert step.get("allow_redirects") is False
    assert "data" not in step
    assert "json" not in step


def test_condition_is_status_and_jndi_marker(step):
    conditions = step["response"]["conditions"]
    assert step["response"]["condition_type"] == "and"
    assert conditions["status_code"]["regex"] == "200"
    assert "JNDI" in conditions["content"]["regex"]


# ---------------------------------------------------------------------------
# Detection behaviour (real engine matcher against captured responses)
# ---------------------------------------------------------------------------


def test_matches_vulnerable_console_response(step):
    # 200 + unauthenticated console JNDI viewer -> the bypass worked.
    assert run_matcher(step, 200, VULNERABLE_BODY)


def test_does_not_match_login_page(step):
    # 200 but the login page has no JNDI-viewer marker -> content gate holds.
    assert not run_matcher(step, 200, LOGIN_BODY)


def test_does_not_match_auth_redirect(step):
    # Patched/non-vulnerable: request is redirected (302) -> status gate holds.
    assert not run_matcher(step, 302, VULNERABLE_BODY)
    assert not run_matcher(step, 302, AUTH_REDIRECT_BODY)
