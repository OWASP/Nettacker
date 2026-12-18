"""Behavioural and regression tests for the wordpress_version_scan module.

These tests load the shipped module definition through Nettacker's
``TemplateLoader`` and exercise both the version-extraction regex and the
full ``response_conditions_matched`` evaluation (HTTP status + body).
"""

import re
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "scan"
    / "wordpress_version.yaml"
)


@pytest.fixture(scope="module")
def raw_module():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def loaded_module():
    return TemplateLoader(
        "wordpress_version_scan",
        {"target": "example.com", "user_agent": "Nettacker-Test"},
    ).load()


@pytest.fixture(scope="module")
def step(loaded_module):
    return loaded_module["payloads"][0]["steps"][0]


@pytest.fixture(scope="module")
def content_regex(step):
    return re.compile(step["response"]["conditions"]["content"]["regex"])


def extract_version(content_regex, body):
    matches = re.findall(content_regex, body)
    return " ".join(sorted(set(matches)))


def make_response(status_code, content):
    return {
        "status_code": str(status_code),
        "reason": "OK" if str(status_code) == "200" else "Not Found",
        "content": content,
        "url": "http://example.com:80/wp-admin/install.php",
        "headers": {"Content-Type": "text/html"},
        "responsetime": 0.05,
    }


# ---------------------------------------------------------------------------
# Module metadata / structure
# ---------------------------------------------------------------------------


def test_module_metadata(raw_module):
    info = raw_module["info"]
    assert info["name"] == f"{MODULE_PATH.stem}_{MODULE_PATH.parent.name}"
    assert info["name"] == "wordpress_version_scan"
    assert "scan" in info["profiles"]
    assert "wordpress" in info["profiles"]


def test_targets_install_php_on_expected_ports(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    assert fuzzer["input_format"].endswith("/wp-admin/install.php")
    data = fuzzer["data"]
    assert data["schema"] == ["http", "https"]
    assert set(data["ports"]) == {80, 443}


def test_requires_exact_http_200_and_logs_content(step):
    response_cfg = step["response"]
    conditions = response_cfg["conditions"]
    assert response_cfg["condition_type"] == "and"
    assert response_cfg["log"] == "response_dependent['content']"
    assert conditions["status_code"]["reverse"] is False
    assert conditions["content"]["reverse"] is False

    status_rx = re.compile(conditions["status_code"]["regex"])
    assert status_rx.findall("200") == ["200"]
    for non_exact in ("2000", "5200", "404", "500", "200\n"):
        assert status_rx.findall(non_exact) == []


# ---------------------------------------------------------------------------
# Positive detections
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "version",
    [
        "6.4.3",
        "6.10.1",
        "6.10.10",
        "6.8",
        "6.4",
    ],
)
def test_extracts_valid_wordpress_versions(content_regex, version):
    body = f'<link rel="stylesheet" href="/wp-admin/css/install.min.css?ver={version}" />'
    assert extract_version(content_regex, body) == version


def test_extracts_version_followed_by_query_param(content_regex):
    body = '<link rel="stylesheet" href="/wp-admin/css/install.min.css?ver=6.10.1&foo=bar" />'
    assert extract_version(content_regex, body) == "6.10.1"


# ---------------------------------------------------------------------------
# Negative detections
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        '<link rel="stylesheet" href="/wp-admin/css/install.min.css?ver=6x4y3" />',
        '<link rel="stylesheet" href="/wp-admin/css/install.min.css?ver=6x10y1" />',
        '<link rel="stylesheet" href="/wp-admin/css/install.min.css?ver=6.10x1" />',
        '<link rel="stylesheet" href="/wp-admin/css/install.min.css?ver=latest" />',
        '<link rel="stylesheet" href="/wp-admin/css/install.min.css" />',
        '<link rel="stylesheet" href="/wp-admin/css/install.min.css?ver=" />',
        "",
    ],
)
def test_rejects_invalid_or_missing_versions(content_regex, body):
    assert re.findall(content_regex, body) == []


# ---------------------------------------------------------------------------
# Full condition matching (status_code + content)
# ---------------------------------------------------------------------------


def test_http_200_with_version_matches(step):
    body = '<link rel="stylesheet" href="/wp-admin/css/install.min.css?ver=6.10.1" />'
    result = response_conditions_matched(step, make_response(200, body))
    assert result
    assert result["status_code"] == ["200"]
    assert result["content"] == ["6.10.1"]
    assert result["log"] == "6.10.1"


@pytest.mark.parametrize("status_code", [404, 403, 500, 2000, 5200])
def test_non_200_with_version_does_not_match(step, status_code):
    body = '<link rel="stylesheet" href="/wp-admin/css/install.min.css?ver=6.10.1" />'
    assert response_conditions_matched(step, make_response(status_code, body)) == {}


def test_rejects_missing_or_failed_response(step):
    assert response_conditions_matched(step, {}) == {}
    assert response_conditions_matched(step, None) == {}
