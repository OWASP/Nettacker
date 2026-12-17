"""Tests for the apache_roller_cve_2026_129448_vuln module."""

import base64
import re
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "vuln"
    / "apache_roller_cve_2026_129448.yaml"
)

MARKER = "Nettacker_CVE_2026_129448"


@pytest.fixture(scope="module")
def module():
    with open(MODULE_PATH, encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def step(module):
    return module["payloads"][0]["steps"][0]


def test_module_metadata(module):
    assert module["info"]["name"] == "apache_roller_cve_2026_129448_vuln"
    assert "vuln" in module["info"]["profiles"]
    assert "cve" in module["info"]["profiles"]


def test_serialized_payload_decodes_to_marker(step):
    match = re.search(r"<ex:serializable>([^<]+)</ex:serializable>", step["data"])
    assert match is not None

    decoded = base64.b64decode(match.group(1))

    # Java serialization stream magic number, then the marker class name.
    assert decoded.startswith(b"\xac\xed\x00\x05")
    assert MARKER.encode() in decoded


def test_request_definition(step):
    assert step["method"] == "post"
    assert step["ssl"] is False
    assert step["headers"]["Content-Type"] == "text/xml"
    assert "ex:serializable" in step["data"]
    assert "<methodName>" in step["data"]


def test_fuzzer_targets_xmlrpc_endpoints(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    data = fuzzer["data"]

    assert fuzzer["input_format"] == "{{schema}}://{target}:{{ports}}/{{paths}}"
    assert "roller-services/xmlrpc" in data["paths"]
    assert "roller/roller-services/xmlrpc" in data["paths"]
    assert set(data["schema"]) == {"http", "https"}
    assert set(data["ports"]) == {80, 443}


def test_response_condition_config(step):
    assert step["response"]["condition_type"] == "and"
    content = step["response"]["conditions"]["content"]
    assert content["reverse"] is False
    assert MARKER in content["regex"]


def test_vulnerable_response_matches(step):
    response = {
        "content": (
            f"""
            <?xml version="1.0" encoding="UTF-8"?>
            <methodResponse xmlns:ex="http://ws.apache.org/xmlrpc/namespaces/extensions">
            <fault>
                <value>
                <struct>
                    <member>
                    <name>faultCode</name>
                    <value>
                        <i4>0</i4>
                    </value>
                    </member>
                    <member>
                    <name>faultString</name>
                    <value>Failed to load class for result object: {MARKER}</value>
                    </member>
                </struct>
                </value>
            </fault>
            </methodResponse>
            """
        )
    }
    assert response_conditions_matched(step, response)


@pytest.mark.parametrize(
    "content",
    [
        "",
        "XML-RPC service is disabled",
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <methodResponse>
        <fault>
            <value>
            <struct>
                <member>
                <name>faultCode</name>
                <value>
                    <int>0</int>
                </value>
                </member>
                <member>
                <name>faultString</name>
                <value>
                    <string>Unsupported XML-RPC value type: ex:serializable</string>
                </value>
                </member>
            </struct>
            </value>
        </fault>
        </methodResponse>
        """,
    ],
)
def test_non_vulnerable_response_does_not_match(step, content):
    assert not response_conditions_matched(step, {"content": content})


def test_failed_request_does_not_match(step):
    assert response_conditions_matched(step, None) == {}
