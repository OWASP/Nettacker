"""Behavioural tests for the gitlab_version_scan module.

These load the shipped module definition and exercise its detection regex the
way the HTTP engine does (``re.findall`` on the response body).  The fixtures
use the real shape of the GitLab ``/help`` page, which embeds a footer string
like ``GitLab Community Edition 17.5.0`` or ``GitLab Enterprise Edition
16.11.2-pre``.

The ``/api/v4/version`` endpoint requires authentication on default installs,
so this module relies on the ``/help`` page (and ``/users/sign_in`` as a
fallback) for unauthenticated detection and version extraction.
"""

import copy
import re
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader

MODULE_PATH = (
    Path(__file__).resolve().parents[2] / "nettacker" / "modules" / "scan" / "gitlab_version.yaml"
)

TEMPLATE_INPUTS = {
    "target": "t",
    "user_agent": "UA",
    "schema": None,
    "ports": None,
    "timeout": 3.0,
}


# ---------------------------------------------------------------------------
# Representative page bodies
# ---------------------------------------------------------------------------

GITLAB_CE_HELP = (
    '<html><body><div class="container">'
    "<h1>GitLab Documentation</h1>"
    '<div class="footer">GitLab Community Edition 17.5.0</div>'
    "</body></html>"
)

GITLAB_EE_HELP = (
    '<html><body><div class="container">'
    "<h1>GitLab Documentation</h1>"
    '<div class="footer">GitLab Enterprise Edition 16.11.2</div>'
    "</body></html>"
)

GITLAB_PRE_RELEASE = (
    '<html><body><div class="container">'
    "<h1>GitLab Documentation</h1>"
    '<div class="footer">GitLab Community Edition 17.6.0-pre</div>'
    "</body></html>"
)

GITLAB_RC_RELEASE = (
    '<html><body><div class="container">'
    "<h1>GitLab Documentation</h1>"
    '<div class="footer">GitLab Enterprise Edition 17.4.0-rc42</div>'
    "</body></html>"
)

GITLAB_NO_VERSION = (
    '<html><body><div class="container">'
    "<h1>GitLab Documentation</h1>"
    '<div class="footer">GitLab Community Edition</div>'
    "</body></html>"
)

GITHUB_PAGE = (
    '<html><body><div class="application-main">'
    '<a class="mr-2" href="/about">GitHub</a>'
    "</body></html>"
)

GITEA_PAGE = (
    '<html><body><div class="page-content">'
    '<a href="https://about.gitea.com">Gitea Version: 1.21.4</a>'
    "</body></html>"
)

GENERIC_PAGE = "<html><head><title>Welcome</title></head><body>Hello World</body></html>"

NOT_FOUND_PAGE = "<html><head><title>404 Not Found</title></head></html>"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def module():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def step(module):
    return module["payloads"][0]["steps"][0]


@pytest.fixture(scope="module")
def content_regex():
    content = TemplateLoader("gitlab_version_scan", TEMPLATE_INPUTS).load()
    return re.compile(
        content["payloads"][0]["steps"][0]["response"]["conditions"]["content"]["regex"]
    )


# ---------------------------------------------------------------------------
# Module metadata / structure
# ---------------------------------------------------------------------------


def test_module_metadata(module):
    info = module["info"]
    assert info["name"] == "gitlab_version_scan"
    assert info["severity"] == 3
    for profile in ("scan", "http", "gitlab", "info_severity"):
        assert profile in info["profiles"]


def test_targets_help_and_signin_pages(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    paths = fuzzer["data"]["paths"]
    assert set(paths) == {"help", "users/sign_in"}
    assert fuzzer["data"]["schema"] == ["http", "https"]
    assert set(fuzzer["data"]["ports"]) == {80, 443, 8080, 8443}


def test_probe_is_non_destructive(step):
    assert step["method"] == "get"
    assert step.get("allow_redirects") is False
    assert "data" not in step
    assert "json" not in step


def test_conditions_require_200_or_302_and_gitlab_marker(step):
    conditions = step["response"]["conditions"]
    assert step["response"]["condition_type"] == "and"
    assert "200" in conditions["status_code"]["regex"]
    assert "302" in conditions["status_code"]["regex"]
    assert "GitLab" in conditions["content"]["regex"]
    assert "Edition" in conditions["content"]["regex"]
    assert conditions["url"]["regex"] == ".*"
    assert conditions["url"]["reverse"] is False
    assert step["response"]["log"] == "response_dependent['content']"


def test_module_loads_through_template_engine():
    content = TemplateLoader("gitlab_version_scan", TEMPLATE_INPUTS).load()
    regex = content["payloads"][0]["steps"][0]["response"]["conditions"]["content"]["regex"]
    assert re.compile(regex).search(GITLAB_CE_HELP)


# ---------------------------------------------------------------------------
# Detection behaviour (content regex against representative responses)
# ---------------------------------------------------------------------------


def test_matches_gitlab_ce(content_regex):
    match = content_regex.search(GITLAB_CE_HELP)
    assert match
    assert match.group(1) == "17.5.0"


def test_matches_gitlab_ee(content_regex):
    match = content_regex.search(GITLAB_EE_HELP)
    assert match
    assert match.group(1) == "16.11.2"


def test_matches_gitlab_pre_release(content_regex):
    match = content_regex.search(GITLAB_PRE_RELEASE)
    assert match
    assert match.group(1) == "17.6.0-pre"


def test_matches_gitlab_rc_release(content_regex):
    match = content_regex.search(GITLAB_RC_RELEASE)
    assert match
    assert match.group(1) == "17.4.0-rc42"


def test_matches_gitlab_without_version(content_regex):
    match = content_regex.search(GITLAB_NO_VERSION)
    assert match
    assert match.group(1) is None


def test_does_not_match_github(content_regex):
    assert not content_regex.search(GITHUB_PAGE)


def test_does_not_match_gitea(content_regex):
    assert not content_regex.search(GITEA_PAGE)


def test_does_not_match_generic_page(content_regex):
    assert not content_regex.search(GENERIC_PAGE)


# ---------------------------------------------------------------------------
# Full matcher path (includes log substitution)
# ---------------------------------------------------------------------------


def _run_full_matcher(step, response):
    sub_step = {
        "response": {
            "condition_type": step["response"]["condition_type"],
            "conditions": copy.deepcopy(step["response"]["conditions"]),
            "log": step["response"]["log"],
        }
    }
    return response_conditions_matched(sub_step, response)


def test_full_matcher_logs_version(step):
    url = "https://gitlab.example.com/help"
    response = {
        "reason": "",
        "url": url,
        "status_code": "200",
        "content": GITLAB_CE_HELP,
        "headers": {},
        "responsetime": 0.1,
    }
    result = _run_full_matcher(step, response)
    assert result, "expected the step to match a GitLab help page"
    assert "log" in result
    assert "17.5.0" in result["log"]
    assert "response dependent error" not in result["log"]


def test_full_matcher_detects_gitlab_without_version(step):
    url = "https://gitlab.example.com/help"
    response = {
        "reason": "",
        "url": url,
        "status_code": "200",
        "content": GITLAB_NO_VERSION,
        "headers": {},
        "responsetime": 0.1,
    }
    result = _run_full_matcher(step, response)
    assert result, "expected the step to detect GitLab even without a version number"
    assert "log" in result
    assert "response dependent error" not in result["log"]


def test_full_matcher_rejects_github(step):
    response = {
        "reason": "",
        "url": "https://github.com/help",
        "status_code": "200",
        "content": GITHUB_PAGE,
        "headers": {},
        "responsetime": 0.1,
    }
    assert not _run_full_matcher(step, response)


def test_full_matcher_rejects_404(step):
    response = {
        "reason": "",
        "url": "https://gitlab.example.com/help",
        "status_code": "404",
        "content": NOT_FOUND_PAGE,
        "headers": {},
        "responsetime": 0.1,
    }
    assert not _run_full_matcher(step, response)


def test_full_matcher_rejects_404_with_gitlab_body(step):
    response = {
        "reason": "",
        "url": "https://gitlab.example.com/help",
        "status_code": "404",
        "content": GITLAB_CE_HELP,
        "headers": {},
        "responsetime": 0.1,
    }
    assert not _run_full_matcher(step, response)
