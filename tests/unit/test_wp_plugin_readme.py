"""Behavioural tests for the wp_plugin_scan readme Stable tag detection.

The module reports a WordPress plugin only when its readme.txt contains a
Stable tag line. Plugins use both "Stable tag:" and "Stable Tag:", two-part
versions such as 28.8, and "trunk", so the regex must accept all of those.
"""

import re
from pathlib import Path

import pytest
import yaml

MODULE_PATH = (
    Path(__file__).resolve().parents[2] / "nettacker" / "modules" / "scan" / "wp_plugin.yaml"
)


@pytest.fixture(scope="module")
def content_regex():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        module = yaml.safe_load(handle)
    return re.compile(module["payloads"][0]["steps"][0]["response"]["conditions"]["content"]["regex"])


@pytest.mark.parametrize(
    "readme, expected",
    [
        ("=== Contact Form 7 ===\nStable tag: 6.2.5\n", ["6.2.5"]),
        ("=== WordPress SEO ===\nStable tag: 28.8\n", ["28.8"]),
        ("=== Jetpack ===\nStable tag: 16.4\n", ["16.4"]),
        ("=== Auto Attachments ===\nStable tag: trunk\n", ["trunk"]),
        ("=== Login Lockdown ===\nStable Tag: 2.19\n", ["2.19"]),
        ("Stable tag:\t1.0-beta1\n", ["1.0-beta1"]),
    ],
)
def test_stable_tag_is_detected(content_regex, readme, expected):
    assert content_regex.findall(readme) == expected


@pytest.mark.parametrize(
    "readme",
    [
        "=== Plugin ===\nRequires at least: 6.0\n",
        "=== Plugin ===\nStable tag:\n",
        "=== Plugin ===\nStable tags: 1.0\n",
    ],
)
def test_missing_stable_tag_is_not_matched(content_regex, readme):
    assert content_regex.findall(readme) == []
