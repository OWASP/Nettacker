"""Tests for the gitlab_cve_2026_85706 module."""

from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "vuln"
    / "gitlab_cve_2026_85706.yaml"
)


@pytest.fixture(scope="module")
def post_step():
    with open(MODULE_PATH, encoding="utf-8") as handle:
        return yaml.safe_load(handle)["payloads"][0]["steps"][1]


def response(
    url="http://1.2.3.4:80/api/v4/projects/42/repository/commits.json?file=",
    status="400",
    content="local file not present",
):
    return {
        "url": url,
        "status_code": status,
        "content": content,
        "headers": {},
    }


def test_real_project_id_and_vulnerable_response_matches(post_step):
    assert response_conditions_matched(post_step, deepcopy(response()))


def test_failed_discovery_fallback_does_not_match(post_step):
    """When project-ID discovery fails, find_and_replace_dependent_values()
    substitutes the literal "error" into the URL. A server with a generic
    400/"local file not present" error handler for any malformed path would
    otherwise be reported as vulnerable despite discovery never succeeding."""
    reply = response(url="http://1.2.3.4:80/api/v4/projects/error/repository/commits.json?file=")
    assert not response_conditions_matched(post_step, reply)


@pytest.mark.parametrize("status", ["200", "401", "403", "500"])
def test_non_400_status_does_not_match(post_step, status):
    assert not response_conditions_matched(post_step, response(status=status))


def test_content_without_the_marker_does_not_match(post_step):
    reply = response(content="not found")
    assert not response_conditions_matched(post_step, reply)
