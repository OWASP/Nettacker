"""Behavioural tests for the keycloak_version_scan module.

These load the shipped module definition and exercise its detection regex the
way the HTTP engine does (``re.findall`` on the response body). The fixtures
use the real shape of a Keycloak OpenID Connect discovery response at
``/realms/master/.well-known/openid-configuration`` (documented at
https://openid.net/specs/openid-connect-discovery-1_0.html and visible on any
Keycloak master realm).

Keycloak intentionally does not expose its server version through an
unauthenticated endpoint - the legacy ``/auth/version`` endpoint was removed in
4.2.1 to avoid leaking version data, and ``/admin/serverinfo`` requires admin
authentication. This module therefore reports presence only; the tests verify
that it matches a Keycloak OIDC discovery response and rejects generic OIDC
providers (Auth0, Okta, Google) that do not use Keycloak's ``/realms/`` issuer
path.
"""

import copy
import re
from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "scan"
    / "keycloak_version.yaml"
)

TEMPLATE_INPUTS = {
    "target": "t",
    "user_agent": "UA",
    "schema": None,
    "ports": None,
    "timeout": 3.0,
}


# ---------------------------------------------------------------------------
# Representative OIDC discovery responses
# ---------------------------------------------------------------------------

# Keycloak 24.x /realms/master/.well-known/openid-configuration response.
KEYCLOAK_OIDC_BODY = (
    '{"issuer":"https://auth.example.com/realms/master",'
    '"authorization_endpoint":"https://auth.example.com/realms/master/'
    'protocol/openid-connect/auth",'
    '"token_endpoint":"https://auth.example.com/realms/master/protocol/'
    'openid-connect/token",'
    '"userinfo_endpoint":"https://auth.example.com/realms/master/protocol/'
    'openid-connect/userinfo",'
    '"jwks_uri":"https://auth.example.com/realms/master/protocol/'
    'openid-connect/certs",'
    '"grant_types_supported":["authorization_code","implicit","refresh_token",'
    '"password","client_credentials"]}'
)

# Legacy Keycloak (<=16) with the /auth/ prefix.
KEYCLOAK_LEGACY_OIDC_BODY = (
    '{"issuer":"https://auth.example.com/auth/realms/master",'
    '"authorization_endpoint":"https://auth.example.com/auth/realms/master/'
    'protocol/openid-connect/auth"}'
)

# Keycloak but a non-master realm (e.g. an application-specific realm): the
# issuer path still ends in a Keycloak-style realm, so this is still Keycloak;
# but the module probes /realms/master specifically, so a non-master realm
# response is only served when the master realm is also present on the host.
# The regex itself anchors on "/realms/master" to avoid matching every OIDC
# body that happens to contain the word "realms".
KEYCLOAK_NON_MASTER_BODY = (
    '{"issuer":"https://auth.example.com/realms/customers",'
    '"authorization_endpoint":"https://auth.example.com/realms/customers/'
    'protocol/openid-connect/auth"}'
)

# Standard OIDC providers that are NOT Keycloak.
AUTH0_OIDC_BODY = (
    '{"issuer":"https://example.auth0.com/",'
    '"authorization_endpoint":"https://example.auth0.com/authorize",'
    '"token_endpoint":"https://example.auth0.com/oauth/token"}'
)

OKTA_OIDC_BODY = (
    '{"issuer":"https://example.okta.com/oauth2/default",'
    '"authorization_endpoint":"https://example.okta.com/oauth2/default/v1/'
    'authorize"}'
)

GOOGLE_OIDC_BODY = (
    '{"issuer":"https://accounts.google.com",'
    '"authorization_endpoint":"https://accounts.google.com/o/oauth2/v2/auth"}'
)

# A plain 404 body (e.g. nginx) so we can confirm the status gate also holds.
NOT_FOUND_BODY = "<html><head><title>404 Not Found</title></head></html>"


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
    # Load through the engine so the regex is the one actually used at runtime
    # (TemplateLoader runs str.format() over the YAML; any literal brace would
    # need doubling).
    content = TemplateLoader("keycloak_version_scan", TEMPLATE_INPUTS).load()
    return re.compile(
        content["payloads"][0]["steps"][0]["response"]["conditions"]["content"]["regex"]
    )


# ---------------------------------------------------------------------------
# Module metadata / structure
# ---------------------------------------------------------------------------


def test_module_metadata(module):
    info = module["info"]
    assert info["name"] == "keycloak_version_scan"
    assert info["severity"] == 3
    for profile in ("scan", "http", "keycloak", "info_severity"):
        assert profile in info["profiles"]


def test_targets_oidc_discovery_on_master_realm(step):
    """Probes the master realm's OIDC discovery URL, with and without the
    legacy /auth/ prefix, so both Keycloak 17+ and earlier releases match."""
    fuzzer = step["url"]["nettacker_fuzzer"]
    paths = fuzzer["data"]["paths"]
    assert set(paths) == {
        "realms/master/.well-known/openid-configuration",
        "auth/realms/master/.well-known/openid-configuration",
    }
    assert fuzzer["data"]["schema"] == ["http", "https"]
    # Common Keycloak-facing web ports (default 8080/8443 plus proxied 80/443).
    assert set(fuzzer["data"]["ports"]) == {80, 443, 8080, 8443}


def test_probe_is_non_destructive(step):
    # GET of a public discovery document; no body, no cookies, no auth.
    assert step["method"] == "get"
    assert step.get("allow_redirects") is False
    assert "data" not in step
    assert "json" not in step


def test_conditions_are_200_and_issuer_marker(step):
    conditions = step["response"]["conditions"]
    assert step["response"]["condition_type"] == "and"
    assert conditions["status_code"]["regex"] == "200"
    # Issuer path ".../realms/master" is Keycloak-specific; neither Auth0, Okta
    # nor Google OIDC providers use this path.
    assert "/realms/master" in conditions["content"]["regex"]
    # A permissive url condition is required so the matched URL is present in
    # condition_results for the ``response_dependent['url']`` log substitution
    # (the substitution helper evals a plain dict lookup, which KeyErrors for
    # any condition that wasn't configured; see nettacker/core/utils/common.py).
    assert conditions["url"]["regex"] == ".*"
    assert conditions["url"]["reverse"] is False
    assert step["response"]["log"] == "response_dependent['url']"


def test_module_loads_through_template_engine():
    """TemplateLoader.load() runs str.format() over the raw YAML before
    parsing, so any literal brace would have to be doubled. Loading through
    the real engine catches a KeyError that plain yaml.safe_load would not."""
    content = TemplateLoader("keycloak_version_scan", TEMPLATE_INPUTS).load()
    regex = content["payloads"][0]["steps"][0]["response"]["conditions"]["content"]["regex"]
    assert re.compile(regex).search(KEYCLOAK_OIDC_BODY)


# ---------------------------------------------------------------------------
# Detection behaviour (engine regex against representative responses)
# ---------------------------------------------------------------------------


def test_matches_modern_keycloak_oidc_response(content_regex):
    # Keycloak 17+: no /auth/ prefix, issuer ends in /realms/master.
    assert content_regex.search(KEYCLOAK_OIDC_BODY)


def test_matches_legacy_keycloak_oidc_response(content_regex):
    # Keycloak <=16: /auth/ prefix is present in the issuer URL.
    assert content_regex.search(KEYCLOAK_LEGACY_OIDC_BODY)


def test_does_not_match_keycloak_non_master_realm(content_regex):
    # The probe hits /realms/master specifically; a /realms/customers body
    # that somehow reaches the matcher must not match - the content gate
    # anchors on "/realms/master" to prevent this cross-realm confusion.
    assert not content_regex.search(KEYCLOAK_NON_MASTER_BODY)


def test_does_not_match_auth0(content_regex):
    assert not content_regex.search(AUTH0_OIDC_BODY)


def test_does_not_match_okta(content_regex):
    assert not content_regex.search(OKTA_OIDC_BODY)


def test_does_not_match_google(content_regex):
    assert not content_regex.search(GOOGLE_OIDC_BODY)


def test_does_not_match_404_body(content_regex):
    assert not content_regex.search(NOT_FOUND_BODY)


# ---------------------------------------------------------------------------
# Full matcher path (includes log substitution)
# ---------------------------------------------------------------------------


def _run_full_matcher(step, response):
    """Run the shipped step through the real HTTP engine matcher.

    Returns the ``condition_results`` dict the engine would hand to the logger.
    A truthy dict (plus a ``log`` entry) means the step counted as a match.
    """
    sub_step = {
        "response": {
            "condition_type": step["response"]["condition_type"],
            "conditions": copy.deepcopy(step["response"]["conditions"]),
            "log": step["response"]["log"],
        }
    }
    return response_conditions_matched(sub_step, response)


def test_full_matcher_logs_detected_url(step):
    """Regression for the CodeRabbit finding on the first commit: when the
    log template references ``response_dependent['url']`` the step must also
    define a ``url`` condition, otherwise the substitution helper silently
    falls back to the literal string "response dependent error" and the
    scan output loses the detected URL.
    """
    url = "https://auth.example.com:8443/realms/master/.well-known/openid-configuration"
    response = {
        "reason": "",
        "url": url,
        "status_code": "200",
        "content": KEYCLOAK_OIDC_BODY,
        "headers": {},
        "responsetime": 0.1,
    }
    result = _run_full_matcher(step, response)
    assert result, "expected the step to match a well-formed Keycloak OIDC response"
    assert "log" in result, "the step defines a log template; it must reach the result"
    # The matcher runs ``" ".join(re.findall(url_regex, response_url))`` through
    # the substitution helper, so the detected URL appears in the log line
    # (surrounded by harmless padding from the ``.*`` url regex). The regression
    # this guards against is a missing ``url`` condition, which would make the
    # helper swallow a KeyError and substitute the literal fallback string
    # "response dependent error" instead of the URL.
    assert url in result["log"]
    assert "response dependent error" not in result["log"]


def test_full_matcher_rejects_auth0(step):
    """End-to-end confirmation that a non-Keycloak OIDC provider does not match
    even when the url/status gates alone would pass.
    """
    response = {
        "reason": "",
        "url": "https://example.auth0.com/.well-known/openid-configuration",
        "status_code": "200",
        "content": AUTH0_OIDC_BODY,
        "headers": {},
        "responsetime": 0.1,
    }
    assert not _run_full_matcher(step, response)
