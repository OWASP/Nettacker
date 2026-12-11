"""Behavioral tests for the wordpress_version_scan module.

These tests load the shipped module definition and exercise both the version
extraction regex and ``response_conditions_matched`` for HTTP status filtering.
"""

import re
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "scan"
    / "wordpress_version.yaml"
)


@pytest.fixture(scope="module")
def module():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def step(module):
    return module["payloads"][0]["steps"][0]


@pytest.fixture(scope="module")
def content_regex(step):
    return re.compile(step["response"]["conditions"]["content"]["regex"])


def test_module_metadata_and_conditions(module, step):
    assert module["info"]["name"] == "wordpress_version_scan"
    assert "wordpress" in module["info"]["profiles"]
    assert "scan" in module["info"]["profiles"]

    response_cfg = step["response"]
    assert response_cfg["condition_type"] == "and"
    assert response_cfg["conditions"]["status_code"]["regex"] == "200"
    assert response_cfg["conditions"]["status_code"]["reverse"] is False
    assert response_cfg["conditions"]["content"]["reverse"] is False
    assert response_cfg["log"] == "response_dependent['content']"


@pytest.mark.parametrize(
    "body, expected",
    [
        ('<link href="/wp-admin/css/install.min.css?ver=6.4.3" />', ["6.4.3"]),
        ('<link href="/wp-admin/css/install.min.css?ver=6.10.1" />', ["6.10.1"]),
        ('<link href="/wp-admin/css/install.min.css?ver=6.10.10" />', ["6.10.10"]),
        ('<link href="/wp-admin/css/install.min.css?ver=6.8" />', ["6.8"]),
        ("x.css?ver=6.8-beta1", ["6.8"]),
    ],
)
def test_extracts_valid_wordpress_versions(content_regex, body, expected):
    assert re.findall(content_regex, body) == expected


@pytest.mark.parametrize(
    "body",
    [
        "x.css?ver=6x4y3",
        "x.css?ver=6x10y1",
        "x.css?ver=6.4x3",
        "x.css?ver=latest",
        '<link href="/wp-admin/css/install.min.css" />',
        "",
    ],
)
def test_rejects_invalid_or_missing_versions(content_regex, body):
    assert re.findall(content_regex, body) == []


def test_requires_http_200_status(step):
    body = '<link href="/wp-admin/css/install.min.css?ver=6.10.1" />'

    matched = response_conditions_matched(
        step,
        {"status_code": "200", "content": body},
    )
    assert matched
    assert matched["status_code"] == ["200"]
    assert matched["content"] == ["6.10.1"]
    assert matched["log"] == "6.10.1"

    rejected = response_conditions_matched(
        step,
        {"status_code": "404", "content": body},
    )
    assert rejected == {}
