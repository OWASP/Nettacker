"""Tests for the metabase_cve_2021_41277_vuln module."""

from pathlib import Path

import pytest
import yaml

from nettacker.core.lib.http import response_conditions_matched

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "nettacker"
    / "modules"
    / "vuln"
    / "metabase_cve_2021_41277.yaml"
)

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
)
WIN_INI = (
    "; for 16-bit app support\n"
    "[fonts]\n"
    "[extensions]\n"
    "[mci extensions]\n"
)


@pytest.fixture(scope="module")
def step():
    with open(MODULE_PATH, encoding="utf-8") as handle:
        return yaml.safe_load(handle)["payloads"][0]["steps"][0]


def resp(status, content):
    
    return {"status_code": str(status), "content": content}


# request structure 

def test_targets_geojson_endpoint(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    assert "/api/geojson?url={{lfi_paths}}" in fuzzer["input_format"]


def test_uses_file_uris_for_both_platforms(step):
    paths = step["url"]["nettacker_fuzzer"]["data"]["lfi_paths"]
    assert "file:///etc/passwd" in paths
    assert "file:///c:/windows/win.ini" in paths
    assert all(p.startswith("file:///") for p in paths)


def test_covers_metabase_default_port(step):
    assert 3000 in step["url"]["nettacker_fuzzer"]["data"]["ports"]


#response matching 

def test_matches_linux_passwd(step):
    assert response_conditions_matched(step, resp(200, PASSWD))


def test_matches_windows_win_ini(step):
    assert response_conditions_matched(step, resp(200, WIN_INI))


@pytest.mark.parametrize("status", [301, 400, 403, 404, 500])
def test_requires_status_200(step, status):
    # Right content but wrong status: the "and" condition must fail.
    assert not response_conditions_matched(step, resp(status, PASSWD))


@pytest.mark.parametrize(
    "body",
    [
        "",
        "<html><title>Metabase</title></html>",
        '{"message":"Invalid URL"}',           
        "root: no colon-delimited fields",     
        "nobody:x:65534:65534::/nonexistent:/bin/false",
    ],
)
def test_ignores_200_without_file_content(step, body):
    assert not response_conditions_matched(step, resp(200, body))
