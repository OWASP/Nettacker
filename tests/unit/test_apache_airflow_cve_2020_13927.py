"""Tests for the apache_airflow_cve_2020_13927 module.

The module's response conditions are run through the real HTTP matcher
(nettacker.core.lib.http.response_conditions_matched).

VULNERABLE and PATCHED are the responses to an unauthenticated
``GET /api/experimental/test`` observed on 2026-12-16 from the official images:

- apache/airflow:1.10.10 (default auth_backend airflow.api.auth.backend.default)
- apache/airflow:1.10.11 (default auth_backend airflow.api.auth.backend.deny_all)
"""

from copy import deepcopy

import pytest

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader

MODULE_NAME = "apache_airflow_cve_2020_13927_vuln"

VULNERABLE = {
    "status_code": "200",
    "content": '{"status":"OK"}\n',
    "headers": {"Content-Type": "application/json"},
}

PATCHED = {
    "status_code": "403",
    "content": "Forbidden",
    "headers": {"Content-Type": "text/html; charset=utf-8"},
}


@pytest.fixture(scope="module")
def module():
    # load through TemplateLoader like a scan does: it str.format()s the YAML text first
    return TemplateLoader(MODULE_NAME, {"target": "127.0.0.1", "user_agent": "test"}).load()


@pytest.fixture(scope="module")
def step(module):
    return module["payloads"][0]["steps"][0]


def test_module_loads_like_a_scan(module):
    assert module["info"]["name"] == MODULE_NAME


def matches(step, response):
    # the matcher adds lower-cased header keys to the response it is given
    return response_conditions_matched(step, deepcopy(response))


def test_unauthenticated_experimental_api_matches(step):
    assert matches(step, VULNERABLE)


@pytest.mark.parametrize(
    "content",
    [
        # Airflow 1.10.3-1.10.10 (Flask 1.x) default: compact jsonify output
        '{"status":"OK"}\n',
        # Airflow 1.10.0-1.10.2 (Flask 0.12) default, or Flask 1.x in debug mode
        '{\n  "status": "OK"\n}\n',
    ],
    ids=["compact", "pretty_printed"],
)
def test_jsonify_body_shapes_match(step, content):
    assert matches(step, {**VULNERABLE, "content": content})


def test_patched_default_deny_all_does_not_match(step):
    assert not matches(step, PATCHED)


@pytest.mark.parametrize("status", ["401", "403", "404", "302", "500"])
def test_non_200_status_does_not_match(step, status):
    assert not matches(step, {**VULNERABLE, "status_code": status})


@pytest.mark.parametrize(
    "content", ['{"status":"FAILED"}', '{"error":"Forbidden"}', "", "<html>OK</html>"]
)
def test_body_without_status_ok_does_not_match(step, content):
    assert not matches(step, {**VULNERABLE, "content": content})


@pytest.mark.parametrize(
    "content",
    ['not json "status":"OK"', '{"status":"OK","version":"1.10.10"}'],
    ids=["status_ok_inside_other_text", "json_object_with_extra_fields"],
)
def test_body_that_is_not_exactly_the_health_check_does_not_match(step, content):
    assert not matches(step, {**VULNERABLE, "content": content})


def test_html_page_with_status_ok_text_does_not_match(step):
    response = {**VULNERABLE, "headers": {"Content-Type": "text/html; charset=utf-8"}}
    assert not matches(step, response)
