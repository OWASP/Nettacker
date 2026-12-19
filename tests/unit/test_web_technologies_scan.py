"""Behavioural tests for header fingerprints in the web_technologies_scan module.

Many regexes in this module were imported from Wappalyzer together with its
metadata suffix (``\\;version:\\1``, ``\\;version:6``, ...). Python's ``re`` reads
that suffix as literal text, so a pattern such as ``^CppCMS/([\\d.]+)$\\;version:\\1``
needs text after the end anchor and can never match. These tests cover the
entries whose suffix was removed (OWASP/Nettacker#1945).

The module is loaded through ``TemplateLoader`` (``str.format`` then YAML, as the
engine does) and every product block is evaluated with
``response_conditions_matched``, the same call the HTTP engine makes for each key
of ``iterative_response_match``.

Wappalyzer fingerprints quoted below come from
https://github.com/enthec/webappanalyzer/tree/7dba7bf3e8b4f25c6a5b4b2c9f5e7a0e73e6a1bf/src/technologies
"""

import copy
import re

import pytest

from nettacker.core.lib.http import response_conditions_matched
from nettacker.core.template import TemplateLoader

MODULE_INPUTS = {"target": "127.0.0.1", "user_agent": "Nettacker"}

# (product, header, value the product sends) for every edited regex.
FIXED_HEADER_ENTRIES = [
    # Fingerprint only: "X-Powered-By: ^(?:E2\s)?Aegea\s(?:v)?([\d\.]+)" (a.json).
    ("Aegea", "X-Powered-By", "E2 Aegea v3940"),
    # Fingerprint only: "Arastta: ^(.+)$" (a.json).
    ("Arastta", "Arastta", "1.6.2"),
    # https://github.com/artyom-beilis/cppcms/blob/HEAD/src/http_response.cpp sets
    # "X-Powered-By: CppCMS/<version>"; tests/proto_test_http_8.out shows "CppCMS/2.0.2".
    ("CppCMS", "X-Powered-By", "CppCMS/2.0.2"),
    # https://community.easyengine.io/t/how-to-remove-easy-engine-from-server-headers/3951
    ("EasyEngine", "x-powered-by", "EasyEngine 2.2.3"),
    # https://discuss.elastic.co/t/curl-request-returns-missing-kbn-version-header/50591
    ("Kibana", "kbn-version", "4.5.0"),
    # Fingerprint only: "X-KoobooCMS-Version: ^(.+)$" (k.json).
    ("Kooboo CMS", "X-KoobooCMS-Version", "4.4.1"),
    # https://wictorwilen.se/blog/sharepoint-mythbusting-the-response-header-contains-the-current-sharepoint-version
    ("Microsoft SharePoint", "MicrosoftSharePointTeamServices", "14.0.0.6114"),
    # Neos.Flow PoweredByMiddleware renders "Flow/<minor> <applicationName>/<minor>" with the
    # default applicationToken "MinorVersion"; Neos sets applicationName "Neos":
    # https://github.com/neos/flow-development-collection/blob/9.0/Neos.Flow/Classes/Http/Middleware/PoweredByMiddleware.php
    ("Neos CMS", "X-Flow-Powered", "Flow/9.0 Neos/9.0"),
    ("Neos Flow", "X-Flow-Powered", "Flow/9.0"),
    # https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens (default "on").
    ("Nginx", "Server", "nginx/1.30.4"),
    # server_tokens off: the version capture group is optional.
    ("Nginx", "Server", "nginx"),
    # Fingerprint only: "OracleCommerceCloud-Version: ^(.+)$" (o.json).
    ("Oracle Commerce Cloud", "OracleCommerceCloud-Version", "21.4.6"),
    # Fingerprint only: "X-PHPFusion: (.+)$", "X-Powered-By: PHP(?:-)?Fusion (.+)$" (p.json).
    ("PHPFusion", "X-PHPFusion", "9.10.30"),
    ("PHPFusion", "X-Powered-By", "PHPFusion 9.10.30"),
    # WebContextInterceptor sets "X-Powered-PublicCMS: <CmsVersion.BASE_VERSION>":
    # https://github.com/sanluan/PublicCMS/blob/HEAD/publiccms-parent/publiccms-core/src/main/java/com/publiccms/interceptor/WebContextInterceptor.java
    ("Public CMS", "X-Powered-PublicCMS", "V5.202406"),
    # Fingerprint only: "X-Powered-By: ^ShopFA ([\d.]+)$" (s.json).
    ("Shopfa", "X-Powered-By", "ShopFA 3.1.0"),
    # Store API context token (32 chars) and language id (32 hex chars):
    # https://developer.shopware.com/docs/guides/integrations-api/general-concepts/request-headers.html
    ("Shopware", "sw-context-token", "bH9cZ2k1Qm4xV0pTdzN4cGU3RnRaYWVO"),
    ("Shopware", "sw-language-id", "2fbb5fe2e29a4d70aa5854ce7ce3e20b"),
    # GeneratorEventSubscriber sets "X-Generator: Sulu/<version>":
    # https://github.com/sulu/sulu/blob/HEAD/src/Sulu/Bundle/WebsiteBundle/EventSubscriber/GeneratorEventSubscriber.php
    ("Sulu", "X-Generator", "Sulu/2.6.5"),
    # https://our.umbraco.com/forum/using/ui-questions/20552-remove-the-umbraco-http-header
    ("Umbraco", "X-Umbraco-Version", "4.7.2"),
    # settingsServerName defaults to "Warp/" ++ warpVersion:
    # https://hackage.haskell.org/package/warp/src/Network/Wai/Handler/Warp/Settings.hs
    ("Warp", "Server", "Warp/3.4.7"),
]

FIXED_PRODUCTS = sorted({product for product, _, _ in FIXED_HEADER_ENTRIES})

PLAIN_HTML = (
    "<!DOCTYPE html>\n<html><head><title>Welcome</title></head><body>It works!</body></html>\n"
)

# Responses from unrelated servers; none of them names a fixed product.
NEUTRAL_RESPONSES = {
    "apache": {"Server": "Apache/2.4.62 (Debian)", "Content-Type": "text/html"},
    "iis": {"Server": "Microsoft-IIS/10.0", "X-Powered-By": "ASP.NET"},
    "caddy": {"Server": "Caddy", "Content-Type": "text/html; charset=utf-8"},
    "python": {"Server": "SimpleHTTP/0.6 Python/3.11.16", "Content-Type": "text/html"},
    "php": {"Server": "Apache", "X-Powered-By": "PHP/8.2.12", "Set-Cookie": "PHPSESSID=1; path=/"},
    "express": {"X-Powered-By": "Express", "Content-Type": "text/html; charset=utf-8"},
    "drupal": {"Server": "Apache", "X-Generator": "Drupal 10 (https://www.drupal.org)"},
    "no_headers": {},
}
GENERIC_NGINX = {"Server": "nginx/1.25.0", "Content-Type": "text/html"}


def make_response(headers, content=PLAIN_HTML):
    """Build the dict ``perform_request_action`` returns for a 200 response."""
    return {
        "reason": "OK",
        "url": "http://127.0.0.1/",
        "status_code": "200",
        "content": content,
        "headers": dict(headers),
        "responsetime": 0.01,
    }


@pytest.fixture(scope="module")
def products():
    module = TemplateLoader("web_technologies_scan", MODULE_INPUTS).load()
    step = module["payloads"][0]["steps"][0]
    return step["response"]["conditions"]["iterative_response_match"]


def match(products, product, headers, content=PLAIN_HTML):
    # response_conditions_matched mutates both arguments, so give it copies.
    return response_conditions_matched(
        copy.deepcopy(products[product]), make_response(headers, content)
    )


def header_regex(products, product, header):
    return products[product]["response"]["conditions"]["headers"][header]["regex"]


@pytest.mark.parametrize("product, header, value", FIXED_HEADER_ENTRIES)
def test_regex_has_no_wappalyzer_metadata(products, product, header, value):
    assert "\\;" not in header_regex(products, product, header)


@pytest.mark.parametrize("product, header, value", FIXED_HEADER_ENTRIES)
def test_product_header_is_detected(products, product, header, value):
    result = match(products, product, {header: value, "Content-Type": "text/html"})
    assert result, f"{product} not detected from {header}: {value}"
    # The detection must come from the fixed header, not from a sibling condition.
    assert result["headers"][header] != []
    assert result["log"].startswith(f"{product} Found")


@pytest.mark.parametrize("product, header, value", FIXED_HEADER_ENTRIES)
def test_regex_cannot_match_empty_string(products, product, header, value):
    regex = header_regex(products, product, header)
    assert re.search(regex, "") is None
    assert match(products, product, {header: ""}) == {}


@pytest.mark.parametrize("name", sorted(NEUTRAL_RESPONSES))
@pytest.mark.parametrize("product", FIXED_PRODUCTS)
def test_no_detection_on_neutral_response(products, product, name):
    assert match(products, product, NEUTRAL_RESPONSES[name]) == {}


@pytest.mark.parametrize("product", [p for p in FIXED_PRODUCTS if p != "Nginx"])
def test_generic_nginx_response_is_only_nginx(products, product):
    assert match(products, product, GENERIC_NGINX) == {}
    assert match(products, "Nginx", GENERIC_NGINX)


@pytest.mark.parametrize(
    "product, header, value",
    [
        ("CppCMS", "X-Powered-By", "PHP/8.2.12"),
        ("Kibana", "kbn-version", "not-a-version"),
        ("Neos CMS", "X-Flow-Powered", "Flow/9.0"),
        ("Nginx", "Server", "openresty/1.25.3.1"),
        ("Shopfa", "X-Powered-By", "ShopFA"),
        ("Shopware", "sw-context-token", "tooShortToken"),
        ("Shopware", "sw-language-id", "not-a-hex-language-id-0000000000"),
        ("Sulu", "X-Generator", "Drupal 10 (https://www.drupal.org)"),
        ("Warp", "Server", "Warp"),
    ],
)
def test_wrong_header_value_is_not_detected(products, product, header, value):
    assert match(products, product, {header: value}) == {}
