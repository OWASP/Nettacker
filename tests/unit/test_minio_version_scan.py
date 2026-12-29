"""Behavioural tests for the minio_version_scan module.

These load the shipped module definition and exercise its detection logic the
way the HTTP engine does (``response_conditions_matched`` against crafted
responses).  The fixtures use the real shape of a MinIO health-check response
at ``/minio/health/live`` (documented at
https://min.io/docs/minio/linux/operations/monitoring/healthcheck-probe.html).

MinIO returns its version in the ``Server`` response header as
``MinIO/RELEASE.YYYY-MM-DDTHH-MM-SSZ``.  The module matches this header to
confirm the target is MinIO and logs the full ``Server`` value so the scan
output includes the release tag.
"""

import copy
import re
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader

MODULE_PATH = (
    Path(__file__).resolve().parents[2] / "nettacker" / "modules" / "scan" / "minio_version.yaml"
)

TEMPLATE_INPUTS = {
    "target": "t",
    "user_agent": "UA",
    "schema": None,
    "ports": None,
    "timeout": 3.0,
}


# ---------------------------------------------------------------------------
# Representative server header values
# ---------------------------------------------------------------------------

MINIO_SERVER_HEADER = "MinIO/RELEASE.2024-11-07T00-52-20Z"
MINIO_CONSOLE_HEADER = "MinIO Console"
NGINX_PROXY_HEADER = "nginx (proxy to MinIO/RELEASE.1.0)"
NGINX_SERVER_HEADER = "nginx/1.25.3"
APACHE_SERVER_HEADER = "Apache/2.4.58 (Ubuntu)"
CADDY_SERVER_HEADER = "Caddy"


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
def header_regex():
    content = TemplateLoader("minio_version_scan", TEMPLATE_INPUTS).load()
    return re.compile(
        content["payloads"][0]["steps"][0]["response"]["conditions"]["headers"]["Server"]["regex"]
    )


# ---------------------------------------------------------------------------
# Module metadata / structure
# ---------------------------------------------------------------------------


def test_module_metadata(module):
    info = module["info"]
    assert info["name"] == "minio_version_scan"
    assert info["severity"] == 3
    for profile in ("scan", "http", "minio", "info_severity"):
        assert profile in info["profiles"]


def test_targets_health_live_endpoint(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    assert "minio/health/live" in fuzzer["input_format"]
    assert fuzzer["data"]["schema"] == ["http", "https"]
    assert set(fuzzer["data"]["ports"]) == {80, 443, 9000, 9001}


def test_probe_is_non_destructive(step):
    assert step["method"] == "get"
    assert step.get("allow_redirects") is False
    assert "data" not in step
    assert "json" not in step


def test_conditions_require_200_and_minio_server_header(step):
    conditions = step["response"]["conditions"]
    assert step["response"]["condition_type"] == "and"
    assert conditions["status_code"]["regex"] == "200"
    assert "MinIO" in conditions["headers"]["Server"]["regex"]
    assert conditions["headers"]["Server"]["reverse"] is False
    assert conditions["url"]["regex"] == ".*"
    assert conditions["url"]["reverse"] is False
    assert (
        step["response"]["log"]
        == "response_dependent['url'] - response_dependent['headers']['Server']"
    )


def test_module_loads_through_template_engine():
    content = TemplateLoader("minio_version_scan", TEMPLATE_INPUTS).load()
    regex = content["payloads"][0]["steps"][0]["response"]["conditions"]["headers"]["Server"][
        "regex"
    ]
    assert re.compile(regex).search(MINIO_SERVER_HEADER)


# ---------------------------------------------------------------------------
# Detection behaviour (header regex against representative values)
# ---------------------------------------------------------------------------


def test_matches_minio_release_header(header_regex):
    assert header_regex.search(MINIO_SERVER_HEADER)


def test_matches_bare_minio_header(header_regex):
    assert header_regex.search("MinIO")


def test_matches_minio_console_header(header_regex):
    assert header_regex.search(MINIO_CONSOLE_HEADER)


def test_does_not_match_nginx_proxy(header_regex):
    assert not header_regex.search(NGINX_PROXY_HEADER)


def test_does_not_match_nginx(header_regex):
    assert not header_regex.search(NGINX_SERVER_HEADER)


def test_does_not_match_apache(header_regex):
    assert not header_regex.search(APACHE_SERVER_HEADER)


def test_does_not_match_caddy(header_regex):
    assert not header_regex.search(CADDY_SERVER_HEADER)


# ---------------------------------------------------------------------------
# Full matcher path (includes header matching + log substitution)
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


def test_full_matcher_logs_url_and_server_version(step):
    url = "https://minio.example.com:9000/minio/health/live"
    response = {
        "reason": "",
        "url": url,
        "status_code": "200",
        "content": "",
        "headers": {"Server": MINIO_SERVER_HEADER},
        "responsetime": 0.05,
    }
    result = _run_full_matcher(step, response)
    assert result, "expected the step to match a MinIO health-live response"
    assert "log" in result
    assert url in result["log"]
    assert "MinIO/RELEASE" in result["log"]
    assert "response dependent error" not in result["log"]


def test_full_matcher_logs_console_header(step):
    url = "https://minio.example.com:9001/minio/health/live"
    response = {
        "reason": "",
        "url": url,
        "status_code": "200",
        "content": "",
        "headers": {"Server": MINIO_CONSOLE_HEADER},
        "responsetime": 0.05,
    }
    result = _run_full_matcher(step, response)
    assert result, "expected the step to match a MinIO Console response"
    assert "log" in result
    assert url in result["log"]
    assert "MinIO Console" in result["log"]
    assert "response dependent error" not in result["log"]


def test_full_matcher_logs_bare_minio_header(step):
    url = "https://minio.example.com:9000/minio/health/live"
    response = {
        "reason": "",
        "url": url,
        "status_code": "200",
        "content": "",
        "headers": {"Server": "MinIO"},
        "responsetime": 0.05,
    }
    result = _run_full_matcher(step, response)
    assert result, "expected the step to match a bare MinIO header"
    assert "log" in result
    assert url in result["log"]
    assert "MinIO" in result["log"]
    assert "response dependent error" not in result["log"]


def test_full_matcher_rejects_nginx(step):
    response = {
        "reason": "",
        "url": "https://example.com:9000/minio/health/live",
        "status_code": "200",
        "content": "",
        "headers": {"Server": NGINX_SERVER_HEADER},
        "responsetime": 0.05,
    }
    assert not _run_full_matcher(step, response)


def test_full_matcher_rejects_missing_server_header(step):
    response = {
        "reason": "",
        "url": "https://example.com:9000/minio/health/live",
        "status_code": "200",
        "content": "",
        "headers": {},
        "responsetime": 0.05,
    }
    assert not _run_full_matcher(step, response)


def test_full_matcher_rejects_404(step):
    response = {
        "reason": "",
        "url": "https://example.com:9000/minio/health/live",
        "status_code": "404",
        "content": "<html>Not Found</html>",
        "headers": {"Server": MINIO_SERVER_HEADER},
        "responsetime": 0.05,
    }
    assert not _run_full_matcher(step, response)
