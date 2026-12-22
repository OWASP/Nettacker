"""Tests for the nextjs_cve_2025_29927_vuln module."""

from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "vuln"
    / "nextjs_cve_2025_29927.yaml"
)

NEXT_PAGE = '<html><script id="__NEXT_DATA__" type="application/json">{}</script></html>'
LOGIN_PAGE = "<html><title>Sign in</title><form action='/login'></form></html>"


@pytest.fixture(scope="module")
def steps():
    with open(MODULE_PATH, encoding="utf-8") as handle:
        return yaml.safe_load(handle)["payloads"][0]["steps"]


@pytest.fixture(scope="module")
def baseline_step(steps):
    return steps[0]


@pytest.fixture(scope="module")
def bypass_step(steps):
    return steps[1]


def resp(status, content="", headers=None):
    return {"status_code": str(status), "content": content, "headers": headers or {}}


def test_has_two_steps(steps):
    assert len(steps) == 2


def test_bypass_step_sends_middleware_subrequest_header(bypass_step):
    headers = bypass_step["headers"]
    assert "middleware" in headers["X-Middleware-Subrequest"]


def test_baseline_step_does_not_send_bypass_header(baseline_step):
    assert "X-Middleware-Subrequest" not in baseline_step["headers"]


def test_both_steps_use_no_redirect_following(steps):
    assert all(step["allow_redirects"] is False for step in steps)


def test_covers_next_dev_port(baseline_step):
    assert 3000 in baseline_step["url"]["nettacker_fuzzer"]["data"]["ports"]


# baseline 


def test_baseline_matches_redirect_to_login(baseline_step):
    response = resp(302, headers={"Location": "/login"})
    assert response_conditions_matched(baseline_step, response)


@pytest.mark.parametrize("status", [200, 301, 404, 500])
def test_baseline_requires_302_or_307(baseline_step, status):
    response = resp(status, headers={"Location": "/login"})
    assert not response_conditions_matched(baseline_step, response)


def test_baseline_ignores_redirect_to_unrelated_location(baseline_step):
    response = resp(302, headers={"Location": "/welcome"})
    assert not response_conditions_matched(baseline_step, response)


# bypass 

def test_bypass_matches_next_page_with_200(bypass_step):
    response = resp(200, NEXT_PAGE)
    assert response_conditions_matched(bypass_step, response)


@pytest.mark.parametrize("status", [302, 307, 403, 404, 500])
def test_bypass_requires_status_200(bypass_step, status):
    response = resp(status, NEXT_PAGE)
    assert not response_conditions_matched(bypass_step, response)


@pytest.mark.parametrize(
    "body",
    [
        "",
        "<html><title>Metabase</title></html>",
        '{"message":"Not found"}',
    ],
)
def test_bypass_ignores_200_without_next_markers(bypass_step, body):
    response = resp(200, body)
    assert not response_conditions_matched(bypass_step, response)

def test_documents_uncorrelated_false_positive(bypass_step):
    public_login = NEXT_PAGE.replace("{}", "{\"page\":\"/login\"}")
    assert response_conditions_matched(bypass_step, resp(200, public_login))