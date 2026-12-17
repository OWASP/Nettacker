"""Behavioural tests for the vite_cve_2026_140097_vuln module.

Loads the shipped YAML module through Nettacker's real template loader and runs
its response conditions through ``response_conditions_matched`` against verbatim
responses captured from vulnerable (Vite 7.3.7) and patched (Vite 7.3.8, 8.3.7)
dev servers.
"""

import copy
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader
from nettacker.core.utils.common import expand_module_steps

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "vuln"
    / "vite_cve_2026_140097.yaml"
)

# Captured from Vite 7.3.7 (vulnerable): marker interpolated directly in template literal.
VULNERABLE_VITE_7_3_7_BODY = (
    "  export default new Proxy({}, {\n"
    "    get(_, key) {\n"
    '      throw new Error(`Module "nettacker_cve_2026_140097" has been externalized '
    'for browser compatibility. Cannot access "nettacker_cve_2026_140097.${key}" in '
    "client code.  See https://vite.dev/guide/troubleshooting.html"
    "#module-externalized-for-browser-compatibility for more details.`)\n"
    "    }\n"
    "  })\n"
)

# Captured from Vite 7.3.8 (patched): marker isolated into const path = "...".
PATCHED_VITE_7_3_8_BODY = (
    "export default new Proxy({}, {\n"
    "  get(_, key) {\n"
    '    const path = "nettacker_cve_2026_140097"\n'
    '    throw new Error(`Module "${path}" has been externalized '
    'for browser compatibility. Cannot access "${path}.${key}" in client code.  '
    "See https://vite.dev/guide/troubleshooting.html"
    "#module-externalized-for-browser-compatibility for more details.`)\n"
    "  }\n"
    "})\n"
)

# Captured from Vite 8.3.7 (patched via Rolldown): marker isolated into const path = "...";.
PATCHED_VITE_8_3_7_BODY = (
    "export default new Proxy({}, {\n"
    "  get(_, key) {\n"
    '    const path = "nettacker_cve_2026_140097";\n'
    '    throw new Error(`Module "${path}" has been externalized '
    'for browser compatibility. Cannot access "${path}.${key}" in client code.  '
    "See https://vite.dev/guide/troubleshooting.html"
    "#module-externalized-for-browser-compatibility for more details.`)\n"
    "  }\n"
    "})\n"
)


@pytest.fixture(scope="module")
def module():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def expanded_step():
    inputs = {
        "target": "127.0.0.1",
        "user_agent": "Nettacker",
        "url_base_path": "",
        "schema": None,
        "ports": None,
        "timeout": 5,
    }
    loaded = TemplateLoader("vite_cve_2026_140097_vuln", inputs).load()
    expanded = expand_module_steps(loaded["payloads"])
    return expanded[0]["steps"][0][0]


def run_matcher(step, status_code, body, content_type="text/javascript"):
    sub_step = {
        "response": {
            "condition_type": step["response"]["condition_type"],
            "conditions": copy.deepcopy(step["response"]["conditions"]),
        }
    }
    headers = {"content-type": content_type} if content_type is not None else {}
    response = {
        "reason": "OK",
        "url": "http://127.0.0.1:5173/@id/__vite-browser-external:nettacker_cve_2026_140097",
        "status_code": str(status_code),
        "content": body,
        "headers": headers,
        "responsetime": 0.05,
    }
    return response_conditions_matched(sub_step, response)


def test_module_metadata(module):
    info = module["info"]
    assert info["name"] == f"{MODULE_PATH.stem}_{MODULE_PATH.parent.name}"
    assert info["name"] == "vite_cve_2026_140097_vuln"
    assert info["severity"] == 9.1
    for profile in ("vuln", "http", "critical_severity", "cve", "cve2026", "cisa_kev", "vite"):
        assert profile in info["profiles"]


def test_probe_is_non_destructive(module):
    step = module["payloads"][0]["steps"][0]
    fuzzer = step["url"]["nettacker_fuzzer"]
    assert step["method"] == "get"
    assert step.get("allow_redirects") is False
    assert "data" not in step
    assert "json" not in step
    expected_path = "/{url_base_path}@id/__vite-browser-external:nettacker_cve_2026_140097"
    assert expected_path in fuzzer["input_format"]
    assert set(fuzzer["data"]["ports"]) == {80, 443, 5173}
    assert fuzzer["data"]["schema"] == ["http", "https"]


@pytest.mark.parametrize(
    ("url_base_path", "expected_url"),
    [
        (
            "",
            "http://127.0.0.1:5173/@id/__vite-browser-external:nettacker_cve_2026_140097",
        ),
        (
            "app/",
            "http://127.0.0.1:5173/app/@id/__vite-browser-external:nettacker_cve_2026_140097",
        ),
    ],
)
def test_respects_url_base_path(url_base_path, expected_url):
    inputs = {
        "target": "127.0.0.1",
        "user_agent": "Nettacker",
        "url_base_path": url_base_path,
        "schema": None,
        "ports": None,
        "timeout": 5,
    }
    loaded = TemplateLoader("vite_cve_2026_140097_vuln", inputs).load()
    steps = expand_module_steps(loaded["payloads"])[0]["steps"][0]
    urls = [step["url"] for step in steps]
    assert expected_url in urls


def test_matches_vulnerable_vite_7_3_7(expanded_step):
    assert run_matcher(expanded_step, 200, VULNERABLE_VITE_7_3_7_BODY, "text/javascript")
    assert run_matcher(
        expanded_step, 200, VULNERABLE_VITE_7_3_7_BODY, "application/javascript; charset=utf-8"
    )


def test_does_not_match_patched_vite_versions(expanded_step):
    assert not run_matcher(expanded_step, 200, PATCHED_VITE_7_3_8_BODY, "text/javascript")
    assert not run_matcher(expanded_step, 200, PATCHED_VITE_8_3_7_BODY, "text/javascript")


@pytest.mark.parametrize("status_code", [301, 302, 403, 404, 500])
def test_does_not_match_non_200_status(expanded_step, status_code):
    assert not run_matcher(
        expanded_step, status_code, VULNERABLE_VITE_7_3_7_BODY, "text/javascript"
    )


@pytest.mark.parametrize("content_type", ["text/html", "text/plain", "application/json", None])
def test_does_not_match_wrong_content_type(expanded_step, content_type):
    assert not run_matcher(expanded_step, 200, VULNERABLE_VITE_7_3_7_BODY, content_type)


def test_does_not_match_unrelated_javascript(expanded_step):
    assert not run_matcher(expanded_step, 200, "console.log('hello');", "text/javascript")
