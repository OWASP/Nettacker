import os
import re

import pytest
import yaml
from schema import Schema, Optional, And, Or

BASE_DIRS = ["nettacker/modules/vuln", "nettacker/modules/scan", "nettacker/modules/brute"]

# ----------------------------
# Utility
# ----------------------------


def get_yaml_files():
    for base in BASE_DIRS:
        for file in os.listdir(base):
            if file.endswith(".yaml"):
                yield os.path.join(base, file)


def load_yaml(file_path):
    """Load and parse a YAML module file as UTF-8."""
    with open(file_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def is_valid_regex(regex: str) -> bool:
    try:
        re.compile(regex)
        return True
    except re.error:
        return False


# ----------------------------
# HTTP Schema
# ----------------------------

HTTP_CONDITION_SCHEMA = Schema(
    {
        Optional("reason"): dict,
        Optional("status_code"): dict,
        Optional("content"): dict,
        Optional("url"): dict,
        Optional("headers"): dict,
        Optional("responsetime"): Or(str, dict),
        Optional("iterative_response_match"): dict,
    },
    ignore_extra_keys=False,  # reject any other condition field
)

HTTP_RESPONSE_SCHEMA = Schema(
    {
        Optional("condition_type"): And(str, lambda s: s.lower() in ["and", "or"]),
        Optional("conditions"): dict,
        Optional("log"): str,
        Optional("dependent_on_temp_event"): str,
        Optional("save_to_temp_events_only"): str,
        Optional("success_conditions"): object,
    },
    ignore_extra_keys=False,
)

HTTP_STEP_SCHEMA = Schema(
    {
        "method": str,
        "url": object,
        Optional("headers"): Or(dict, [dict]),
        Optional("timeout"): int,
        Optional("allow_redirects"): bool,
        Optional("ssl"): bool,
        Optional("data"): object,
        Optional("json"): object,
        Optional("ports"): object,
        Optional("usernames"): object,
        Optional("passwords"): object,
        Optional("response"): dict,
    },
    ignore_extra_keys=False,
)

HTTP_PAYLOAD_SCHEMA = Schema(
    {
        "library": "http",
        "steps": [HTTP_STEP_SCHEMA],
    },
    ignore_extra_keys=True,
)


# ----------------------------
# SOCKET Schema
# ----------------------------

SOCKET_PAYLOAD_SCHEMA = Schema(
    {
        "library": "socket",
        "steps": list,
    },
    ignore_extra_keys=True,
)

# ----------------------------
# BRUTE Schema
# ----------------------------

BRUTE_LIBRARIES = {
    "ftp",
    "ftps",
    "pop3",
    "pop3s",
    "smtp",
    "smtps",
    "ssh",
    "telnet",
    "smb",
}

PASSWORD_FUZZER_SCHEMA = Schema(
    {
        "nettacker_fuzzer": {
            "input_format": str,
            "prefix": Or(str, None),
            "suffix": Or(str, None),
            "interceptors": Or(list, None),
            "data": {"passwords": {"read_from_file": str}},
        }
    },
    ignore_extra_keys=False,
)

BRUTE_RESPONSE_SCHEMA = Schema(
    {
        Optional("condition_type"): And(str, lambda s: s.lower() in ["and", "or"]),
        "conditions": {
            "successful_login": {
                "regex": str,
                "reverse": bool,
            }
        },
    },
    ignore_extra_keys=False,
)

BRUTE_STEP_SCHEMA = Schema(
    {
        "method": "brute_force",
        Optional("timeout"): int,
        Optional("authentication_attempts"): And(int, lambda attempts: attempts >= 1),
        "host": str,
        "ports": [int],
        Optional("usernames"): list,
        "passwords": PASSWORD_FUZZER_SCHEMA,
        "response": BRUTE_RESPONSE_SCHEMA,
    },
    ignore_extra_keys=False,
)

BRUTE_PAYLOAD_SCHEMA = Schema(
    {
        "library": And(str, lambda s: s in BRUTE_LIBRARIES),
        "steps": [BRUTE_STEP_SCHEMA],
    },
    ignore_extra_keys=False,
)


# ----------------------------
# Validation Logic
# ----------------------------


def extract_brute_regexes(payloads):
    regexes = []

    for payload in payloads:
        BRUTE_PAYLOAD_SCHEMA.validate(payload)

        for step in payload.get("steps", []):
            response = step.get("response", {})
            conditions = response.get("conditions", {})

            if "successful_login" in conditions:
                regex = conditions["successful_login"].get("regex")
                if regex is not None:
                    regexes.append(regex)

    return regexes


def validate_http_conditions(conditions: dict):
    HTTP_CONDITION_SCHEMA.validate(conditions)
    regexes = []
    # Validate nested iterative_response_match structure
    if "iterative_response_match" in conditions:
        for vendor_name, vendor_block in conditions["iterative_response_match"].items():
            assert (
                "response" in vendor_block
            ), f"Missing 'response' inside iterative_response_match -> {vendor_name}"

            nested_response = vendor_block["response"]

            HTTP_RESPONSE_SCHEMA.validate(nested_response)

            if "conditions" in nested_response:
                HTTP_CONDITION_SCHEMA.validate(nested_response["conditions"])
                nested_conditions = nested_response["conditions"]
                for field, value in nested_conditions.items():
                    if isinstance(value, dict) and "regex" in value:
                        regexes.append(value["regex"])
                    # Headers special structure
                    if field == "headers" and isinstance(value, dict):
                        for header_name, header_block in value.items():
                            if isinstance(header_block, dict) and "regex" in header_block:
                                regexes.append(header_block["regex"])

    return regexes


def extract_http_regexes(payloads):
    regexes = []

    for payload in payloads:
        HTTP_PAYLOAD_SCHEMA.validate(payload)

        for step in payload.get("steps", []):
            response = step.get("response", {})

            if response:
                HTTP_RESPONSE_SCHEMA.validate(response)

            conditions = response.get("conditions", {})
            if not conditions:
                continue

            regexes.extend(validate_http_conditions(conditions))
            for field, value in conditions.items():
                # simple regex fields (status_code, reason, url, content, responsetime)
                if isinstance(value, dict) and "regex" in value:
                    regexes.append(value["regex"])
                # headers case
                if field == "headers":
                    for header_name, header_block in value.items():
                        if isinstance(header_block, dict) and "regex" in header_block:
                            regexes.append(header_block["regex"])

    return regexes


def extract_socket_regexes(payloads):
    regexes = []

    for payload in payloads:
        SOCKET_PAYLOAD_SCHEMA.validate(payload)

        for step in payload.get("steps", []):
            response = step.get("response", {})
            conditions = response.get("conditions", {})

            if "service" in conditions:  # for port.yaml
                services = conditions["service"]
                for service_block in services.values():
                    if isinstance(service_block, dict) and "regex" in service_block:
                        regexes.append(service_block["regex"])

            elif "time_response" in conditions:  # for icmp.yaml
                tr = conditions["time_response"]
                if isinstance(tr, dict) and "regex" in tr:
                    regexes.append(tr["regex"])

    return regexes


@pytest.mark.parametrize("yaml_file", list(get_yaml_files()))
def test_yaml_schema_and_regex_valid(yaml_file):
    data = load_yaml(yaml_file)
    payloads = data.get("payloads", [])

    http_payloads = [p for p in payloads if p.get("library") == "http"]
    socket_payloads = [p for p in payloads if p.get("library") == "socket"]
    brute_payloads = [p for p in payloads if p.get("library") in BRUTE_LIBRARIES]

    if not http_payloads and not socket_payloads and not brute_payloads:
        pytest.skip(
            f"{yaml_file}: no supported payload libraries found (expected http, socket, or brute protocols)"
        )

    regexes = []
    if http_payloads:
        regexes.extend(extract_http_regexes(http_payloads))
    if socket_payloads:
        regexes.extend(extract_socket_regexes(socket_payloads))
    if brute_payloads:
        regexes.extend(extract_brute_regexes(brute_payloads))

    for regex in regexes:
        assert is_valid_regex(regex), f"Invalid regex in {yaml_file}: `{regex}`"


WEB_TECHNOLOGIES_YAML = "nettacker/modules/scan/web_technologies.yaml"


@pytest.fixture(scope="module")
def web_technologies_data():
    """Load the web_technologies_scan module YAML once for regression tests."""
    return load_yaml(WEB_TECHNOLOGIES_YAML)


def _get_iterative_header_regex(data: dict, technology: str, header_name: str) -> str:
    """Return the configured header regex for a technology in web_technologies.yaml."""
    conditions = data["payloads"][0]["steps"][0]["response"]["conditions"]
    matches = conditions["iterative_response_match"]
    return matches[technology]["response"]["conditions"]["headers"][header_name]["regex"]


def test_web_technologies_no_wappalyzer_metadata(web_technologies_data):
    """Ensure web_technologies.yaml regexes contain no leftover Wappalyzer metadata suffixes."""
    http_payloads = [
        p for p in web_technologies_data.get("payloads", []) if p.get("library") == "http"
    ]
    regexes = extract_http_regexes(http_payloads)

    for regex in regexes:
        assert r"\;version:" not in regex and r"\;confidence:" not in regex, (
            f"Leftover Wappalyzer metadata in {WEB_TECHNOLOGIES_YAML}: `{regex}`"
        )


@pytest.mark.parametrize(
    ("technology", "header_name", "sample"),
    [
        ("Nginx", "Server", "nginx/1.25.0"),
        ("CppCMS", "X-Powered-By", "CppCMS/1.2.1"),
    ],
)
def test_web_technologies_fingerprint_regex_matches(
    web_technologies_data, technology, header_name, sample
):
    """Verify real-world header samples match Nginx and CppCMS patterns loaded from YAML."""
    regex = _get_iterative_header_regex(web_technologies_data, technology, header_name)
    assert re.search(regex, sample) is not None, (
        f"{technology} {header_name} regex `{regex}` failed to match `{sample}`"
    )


@pytest.mark.parametrize(
    ("technology", "matching_cookie"),
    [
        ("ElasticSuite", "STVID=123; Path=/"),
        ("Magento", "frontend=abc123; HttpOnly"),
        ("Service Provider Pro", "spp_session=xyz; Path=/"),
        ("Snowplow Analytics", "sp=uuid-123; Path=/"),
    ],
)
def test_web_technologies_set_cookie_no_empty_branch(
    web_technologies_data, technology, matching_cookie
):
    """Guard stripped Set-Cookie regexes against trailing '|' empty-branch false positives."""
    regex = _get_iterative_header_regex(web_technologies_data, technology, "Set-Cookie")
    assert re.search(regex, matching_cookie) is not None
    assert re.search(regex, "sessionid=abc123; Path=/") is None, (
        f"{technology} Set-Cookie regex `{regex}` falsely matched unrelated cookie"
    )


@pytest.mark.parametrize(
    ("technology", "header_name"),
    [
        ("Shopify", "x-shopid"),
        ("Shopify", "x-shopify-stage"),
        ("Shopware", "sw-invalidation-states"),
        ("Shopware", "sw-version-id"),
        ("Tebex", "tb-cache-country"),
        ("Tebex", "tb-cache-group"),
        ("Tebex", "tb-node"),
    ],
)
def test_web_technologies_header_presence_regex_is_valid_string(
    web_technologies_data, technology, header_name
):
    """Ensure header-presence-only patterns remain empty strings rather than YAML None."""
    regex = _get_iterative_header_regex(web_technologies_data, technology, header_name)
    assert isinstance(regex, str) and regex == ""
    assert is_valid_regex(regex)
