"""Tests for the Portainer version scan module's response matcher."""

import re

import pytest

from nettacker.core.template import TemplateLoader


@pytest.fixture(scope="module")
def module():
    return TemplateLoader(
        "portainer_version_scan",
        {"target": "127.0.0.1", "user_agent": "test", "schema": None, "ports": None},
    ).load()


@pytest.fixture(scope="module")
def step(module):
    return module["payloads"][0]["steps"][0]


@pytest.fixture(scope="module")
def content_regex(step):
    regex = step["response"]["conditions"]["content"]["regex"]
    return re.compile(regex)


def test_module_metadata_and_endpoint(module, step):
    assert module["info"]["name"] == "portainer_version_scan"
    assert "portainer" in module["info"]["profiles"]
    assert step["url"]["nettacker_fuzzer"]["input_format"].endswith("/api/system/status")
    assert set(step["url"]["nettacker_fuzzer"]["data"]["ports"]) == {80, 443, 9000, 9443}


@pytest.mark.parametrize(
    "body, expected",
    [
        (
            '{"Version":"2.0.0","demoEnvironment":{"enabled":true},'
            '"instanceID":"299ab403-70a8-4c05-92f7-bf7a994d50df"}',
            "2.0.0",
        ),
        (
            '{"InstanceID":"299ab403-70a8-4c05-92f7-bf7a994d50df",'
            '"Version":"2.39.0"}',
            "2.39.0",
        ),
        (
            '{\n  "version": "v2.40.0-rc1",\n'
            '  "instanceID": "299ab403-70a8-4c05-92f7-bf7a994d50df"\n}',
            "v2.40.0-rc1",
        ),
    ],
)
def test_extracts_version_from_portainer_status(content_regex, body, expected):
    assert re.findall(content_regex, body) == [expected]


@pytest.mark.parametrize(
    "body",
    [
        '{"status":"ok","version":"2.39.0"}',
        '{"instanceID":"not-a-uuid","Version":"2.39.0"}',
        '{"instanceID":"299ab403-70a8-4c05-92f7-bf7a994d50df","Version":"unknown"}',
        "",
    ],
)
def test_does_not_match_unrelated_or_invalid_responses(content_regex, body):
    assert re.findall(content_regex, body) == []


def test_content_regex_has_one_capture_group(content_regex):
    assert content_regex.groups == 1
