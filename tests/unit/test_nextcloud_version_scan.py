"""Behavioural tests for the nextcloud_version_scan module.

These tests load the shipped module definition and exercise its version
detection regex exactly the way the HTTP engine does (``re.findall`` on the
response body, then joined into the log line).

Every positive body below was captured verbatim from ``/status.php`` of the
official ``nextcloud`` Docker image after a completed install
(``"installed":true``), for Nextcloud 13, 16, 20, 24, 28, 31, 33 and 35. They
cover the two response shapes Nextcloud has used (without and with the
``extendedSupport`` key, which first appears in the 20.x images tested),
maintenance mode, an instance that was never set up, and instances rebranded
through the theming app.

The negative bodies cover ownCloud (which shares the ``status.php`` format),
the trusted-domain error Nextcloud returns when the request's Host header is not
in ``trusted_domains``, a rebranded pre-20 Nextcloud (a documented limitation),
and unrelated ``status.php`` responses.
"""

import re
import time
from pathlib import Path

import pytest
import yaml

from nettacker.core.template import TemplateLoader

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "scan"
    / "nextcloud_version.yaml"
)


def status_body(version, versionstring, productname="Nextcloud", extended=True, **overrides):
    """Build a status.php body in Nextcloud's exact key order and JSON spacing."""
    fields = {
        "installed": "true",
        "maintenance": "false",
        "needsDbUpgrade": "false",
    }
    fields.update(overrides)
    body = (
        f'{{"installed":{fields["installed"]},"maintenance":{fields["maintenance"]},'
        f'"needsDbUpgrade":{fields["needsDbUpgrade"]},"version":"{version}",'
        f'"versionstring":"{versionstring}","edition":"","productname":"{productname}"'
    )
    if extended:
        body += ',"extendedSupport":false'
    return body + "}"


@pytest.fixture(scope="module")
def module():
    # Load through TemplateLoader, as the engine does, so any template
    # formatting is applied before the regex is used.
    loader = TemplateLoader(
        "nextcloud_version_scan", {"user_agent": "test-agent", "target": "example.com"}
    )
    return yaml.safe_load(loader.format())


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
    a single-capture-group regex logs just the captured version string.
    """
    matches = re.findall(content_regex, body)
    return " ".join(sorted(set(matches)))


# ---------------------------------------------------------------------------
# Module metadata / structure
# ---------------------------------------------------------------------------


def test_module_metadata(module):
    info = module["info"]
    # ArgParser.load_modules derives the module id as "<file stem>_<parent dir>".
    assert info["name"] == f"{MODULE_PATH.stem}_{MODULE_PATH.parent.name}"
    assert info["name"] == "nextcloud_version_scan"
    assert "scan" in info["profiles"]
    assert "nextcloud" in info["profiles"]


def test_targets_status_endpoint_on_expected_ports(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    assert fuzzer["input_format"].endswith("/status.php")
    data = fuzzer["data"]
    assert data["schema"] == ["http", "https"]
    assert set(data["ports"]) == {80, 443}


def test_requires_http_200_without_following_redirects(step):
    conditions = step["response"]["conditions"]
    assert conditions["status_code"]["regex"] == "200"
    assert step["response"]["condition_type"] == "and"
    assert step["response"]["log"] == "response_dependent['content']"
    assert step["allow_redirects"] is False


# ---------------------------------------------------------------------------
# Detection: fully installed instances across major versions (captured bodies)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body, expected",
    [
        # Pre-20 shape: no extendedSupport key.
        (status_body("13.0.12.1", "13.0.12", extended=False), "13.0.12"),
        (status_body("16.0.11.1", "16.0.11", extended=False), "16.0.11"),
        # 20 and later: extendedSupport key appended.
        (status_body("20.0.14.2", "20.0.14"), "20.0.14"),
        (status_body("24.0.12.1", "24.0.12"), "24.0.12"),
        (status_body("28.0.14.1", "28.0.14"), "28.0.14"),
        (status_body("31.0.14.1", "31.0.14"), "31.0.14"),
        (status_body("33.0.12.2", "33.0.12"), "33.0.12"),
        (status_body("35.0.4.3", "35.0.4"), "35.0.4"),
    ],
)
def test_reports_versionstring_for_installed_instances(content_regex, body, expected):
    assert extract_version(content_regex, body) == expected


@pytest.mark.parametrize(
    "body, expected",
    [
        # Maintenance mode still answers 200 with the version (13 and 35 checked live).
        (status_body("13.0.12.1", "13.0.12", extended=False, maintenance="true"), "13.0.12"),
        (status_body("35.0.4.3", "35.0.4", maintenance="true"), "35.0.4"),
        # Older releases print a notice after the JSON in maintenance mode.
        (
            status_body("13.0.12.1", "13.0.12", extended=False, maintenance="true")
            + "Nextcloud is in maintenance mode - no apps have been loaded\n",
            "13.0.12",
        ),
        # An instance whose setup was never completed still reports its real version.
        (status_body("35.0.4.3", "35.0.4", installed="false"), "35.0.4"),
        # Pending database upgrade after an image update.
        (status_body("28.0.14.1", "28.0.14", needsDbUpgrade="true"), "28.0.14"),
        # Rebranded through the theming app: productname changes, but 20+ still
        # carries the Nextcloud-only extendedSupport key.
        (status_body("20.0.14.2", "20.0.14", productname="Acme Cloud"), "20.0.14"),
        (status_body("35.0.4.3", "35.0.4", productname="Acme Cloud"), "35.0.4"),
        # Extended-support (enterprise) builds.
        (
            status_body("28.0.14.1", "28.0.14").replace(
                '"extendedSupport":false', '"extendedSupport":true'
            ),
            "28.0.14",
        ),
        # Pre-release version strings.
        (status_body("33.0.0.8", "33.0.0 RC2"), "33.0.0 RC2"),
        (status_body("28.0.0.5", "28.0.0 beta 1"), "28.0.0 beta 1"),
        # Rebranded name containing a JSON-escaped double quote.
        (
            '{"installed":true,"maintenance":false,"needsDbUpgrade":false,'
            '"version":"31.0.14.1","versionstring":"31.0.14","edition":"",'
            '"productname":"Acme \\"Cloud\\"","extendedSupport":true}',
            "31.0.14",
        ),
        # Pretty-printed JSON (e.g. re-serialised by a proxy).
        (
            '{\n  "installed": true,\n  "version": "31.0.14.1",\n  "versionstring": "31.0.14",\n'
            '  "edition": "",\n  "productname": "Nextcloud",\n  "extendedSupport": false\n}',
            "31.0.14",
        ),
    ],
)
def test_reports_versionstring_for_other_states(content_regex, body, expected):
    assert extract_version(content_regex, body) == expected


# ---------------------------------------------------------------------------
# False positives / known limitations: nothing is captured
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        # ownCloud 10.15 (owncloud/server image), same endpoint and similar shape.
        '{"installed":true,"maintenance":false,"needsDbUpgrade":false,"version":"10.15.3.0",'
        '"versionstring":"10.15.3","edition":"Community","productname":"ownCloud",'
        '"product":"ownCloud"}',
        # ownCloud with an empty edition must still not match.
        '{"installed":true,"maintenance":false,"needsDbUpgrade":false,"version":"10.0.10.4",'
        '"versionstring":"10.0.10","edition":"","productname":"ownCloud"}',
        # Host header not in trusted_domains (and not localhost/127.x): every tested
        # version returns HTTP 400 with this body, so no version is available
        # (documented limitation).
        '{"error": "Trusted domain error.", "code": 15}',
        # Rebranded Nextcloud before 20 (no extendedSupport key): not detected
        # (documented limitation).
        status_body("16.0.11.1", "16.0.11", productname="Acme Cloud", extended=False),
        # Terminal control characters inside versionstring (ESC sequence, newline,
        # carriage return, DEL) must not reach the logged output.
        '{"versionstring":"31.0.14\x1b[2J\x1b[H","edition":"","productname":"Nextcloud"}',
        '{"versionstring":"31.0.14\nfake line","edition":"","productname":"Nextcloud"}',
        '{"versionstring":"31.0.14\r","edition":"","productname":"Nextcloud"}',
        '{"versionstring":"31.0.14\x7f","edition":"","productname":"Nextcloud"}',
        # C1 control (U+009B, CSI) and a Unicode bidi override must not match either.
        '{"versionstring":"31.0.14\u009b2J","edition":"","productname":"Nextcloud"}',
        '{"versionstring":"31.0.14\u202e","edition":"","productname":"Nextcloud"}',
        # Empty version values.
        '{"installed":true,"version":"","versionstring":"","edition":"","productname":"Nextcloud"}',
        # Unrelated status.php / status pages.
        '{"status":"ok","version":"1.2.3"}',
        "pool:                 www\nprocess manager:      dynamic\nstart time:           15/Dec/2026",
        "<html><head><title>404 Not Found</title></head><body>Not Found</body></html>",
        # Empty body.
        "",
    ],
)
def test_no_false_positive_match(content_regex, body):
    assert re.findall(content_regex, body) == []


def test_unterminated_long_version_fails_fast(content_regex):
    # A hostile reply with a huge version string and no closing quote must not
    # make the regex backtrack over the digits again and again.
    body = '"versionstring":"1.' + "1" * 64000
    start = time.perf_counter()
    assert re.findall(content_regex, body) == []
    assert time.perf_counter() - start < 0.5
