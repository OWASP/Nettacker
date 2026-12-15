"""Behavioural tests for the wordpress_version_scan module.

These tests load the shipped module definition and exercise its version
detection regex exactly the way the HTTP engine does (``re.findall`` on the
response body, then joined into the log line). WordPress serves its
``/wp-admin/install.php`` page with asset URLs such as
``/wp-admin/css/install.min.css?ver=6.10.1``; the module reports the version
string found in the ``ver`` query parameter of a ``.css`` asset. Like the other
``*_version_scan`` modules this is a fingerprint only - it makes no claim about
whether the build is vulnerable.
"""

import re
from pathlib import Path

import pytest
import yaml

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


def extract_version(content_regex, body):
    """Reproduce how the engine turns the content condition into a log value.

    ``http.response_conditions_matched`` runs ``re.findall`` over the body and
    ``base`` joins the (de-duplicated) matches with spaces for the log line, so
    a single-capture-group regex logs just the captured version strings.
    """
    matches = re.findall(content_regex, body)
    return " ".join(sorted(set(matches)))


# ---------------------------------------------------------------------------
# Module metadata / structure
# ---------------------------------------------------------------------------


def test_module_metadata(module):
    info = module["info"]
    assert info["name"] == "wordpress_version_scan"
    assert "wordpress" in info["profiles"]
    assert "scan" in info["profiles"]


def test_targets_the_install_page_on_expected_ports(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    assert fuzzer["input_format"].endswith("/wp-admin/install.php")
    data = fuzzer["data"]
    assert data["schema"] == ["http", "https"]
    assert set(data["ports"]) == {80, 443}


def test_logs_the_content_condition(step):
    assert step["response"]["log"] == "response_dependent['content']"


# ---------------------------------------------------------------------------
# Detection: the version is captured for every documented response shape
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body, expected",
    [
        # Single-digit version segments (the shape the module was written for).
        ('<link href="/wp-admin/css/install.min.css?ver=6.4.3" />', "6.4.3"),
        # Two-digit minor version, e.g. WordPress 6.10.1.
        ('<link href="/wp-admin/css/install.min.css?ver=6.10.1" />', "6.10.1"),
        # Two-digit minor and patch versions.
        ('<link href="/wp-admin/css/install.min.css?ver=6.10.12" />', "6.10.12"),
        # Three-digit major/minor, e.g. a future 10.0.0 release.
        ('<link href="/wp-admin/css/install.min.css?ver=10.0.0" />', "10.0.0"),
        # Extra query parameters after the version.
        ('<link href="/wp-admin/css/install.min.css?ver=6.4.3&foo=bar" />', "6.4.3"),
        # Single quotes and no trailing slash, as some themes render it.
        ("<link href='/wp-admin/css/install.min.css?ver=6.5.2'>", "6.5.2"),
    ],
)
def test_logs_only_the_version_string(content_regex, body, expected):
    assert extract_version(content_regex, body) == expected


def test_multiple_asset_versions_are_all_reported(content_regex):
    body = (
        '<link href="/wp-admin/css/install.min.css?ver=6.10.1" />'
        '<link href="/wp-admin/css/login.min.css?ver=6.10.1" />'
        '<link href="/wp-admin/css/forms.min.css?ver=6.4.3" />'
    )
    assert extract_version(content_regex, body) == "6.10.1 6.4.3"


# ---------------------------------------------------------------------------
# False positives: nothing is captured for unrelated or malformed responses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        # Unescaped wildcards previously accepted this as a version.
        '<link href="/wp-admin/css/install.min.css?ver=6x4y3" />',
        # Two-segment version: not the x.y.z shape this module reports.
        '<link href="/wp-admin/css/install.min.css?ver=6.10" />',
        # No version at all.
        '<link href="/wp-admin/css/install.min.css" />',
        # Version parameter on a non-CSS asset.
        '<script src="/wp-admin/js/common.min.js?ver=6.4.3"></script>',
        # The install page for a fresh WordPress install carries no assets.
        "<!DOCTYPE html><html><body>Welcome to WordPress</body></html>",
        # Empty body.
        "",
    ],
)
def test_no_false_positive_match(content_regex, body):
    assert re.findall(content_regex, body) == []
