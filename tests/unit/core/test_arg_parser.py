import sys
from unittest.mock import patch

import netaddr
import pytest

from nettacker.config import Config
from nettacker.core.arg_parser import ArgParser


class ApiStarted(Exception):
    pass


@pytest.fixture
def start_api():
    with patch("nettacker.api.engine.start_api_server", side_effect=ApiStarted) as mock:
        yield mock


def parse(*args):
    """Run ArgParser with --start-api and the given arguments."""
    with patch.object(sys, "argv", ["nettacker", "--start-api", *args]):
        try:
            ArgParser()
        except ApiStarted:
            pass


@pytest.mark.parametrize(
    "whitelist",
    [
        "192.0.2.10-192.0.2.1",
        "2001:db8::a-2001:db8::1",
        "192.0.2.1,192.0.2.10-192.0.2.1",
        "192.0.2.1,2001:db8::a-2001:db8::1",
        "192.0.2.1,not-an-ip",
        "",
        "192.0.2.1,,192.0.2.2",
        "192.0.2.1,",
        "10.1",
        "10.0.0.0/33",
    ],
)
def test_invalid_whitelist_never_starts_api(start_api, whitelist):
    with pytest.raises(SystemExit) as exit_info:
        parse("--api-client-whitelisted-ips", whitelist)

    assert exit_info.value.code == 1
    start_api.assert_not_called()


def test_invalid_whitelist_error_names_entry(start_api):
    with patch("nettacker.core.arg_parser.die_failure", side_effect=SystemExit(1)) as die:
        with pytest.raises(SystemExit):
            parse("--api-client-whitelisted-ips", "192.0.2.1,bad")

    assert "'bad'" in die.call_args.args[0]


def test_valid_whitelist_is_parsed(start_api):
    parse(
        "--api-client-whitelisted-ips",
        "192.0.2.1, 192.0.2.4-192.0.2.6,192.0.2.8/31,2001:db8::1,2001:db8::a-2001:db8::b",
    )

    start_api.assert_called_once()
    whitelist = start_api.call_args.args[0].api_client_whitelisted_ips
    assert sorted(str(ip) for ip in whitelist) == [
        "192.0.2.1",
        "192.0.2.4",
        "192.0.2.5",
        "192.0.2.6",
        "192.0.2.8",
        "192.0.2.9",
        "2001:db8::1",
        "2001:db8::a",
        "2001:db8::b",
    ]


@pytest.mark.parametrize(
    "entry",
    [
        "2001:DB8::1",
        "2001:db8:0:0:0:0:0:1",
        "2001:0db8:0000:0000:0000:0000:0000:0001",
    ],
)
def test_whitelist_matches_ipv6_regardless_of_spelling(start_api, entry):
    # Werkzeug reports clients in compressed lowercase form.
    parse("--api-client-whitelisted-ips", entry)

    whitelist = start_api.call_args.args[0].api_client_whitelisted_ips
    assert netaddr.IPAddress("2001:db8::1") in whitelist


def test_whitelist_keeps_large_networks_unexpanded(start_api):
    # Expanding these address by address would never finish for the IPv6 /64.
    parse("--api-client-whitelisted-ips", "10.0.0.0/8,fd00::/64")

    whitelist = start_api.call_args.args[0].api_client_whitelisted_ips
    assert whitelist == netaddr.IPSet(["10.0.0.0/8", "fd00::/64"])
    assert netaddr.IPAddress("10.255.255.254") in whitelist
    assert netaddr.IPAddress("fd00::ffff:ffff:ffff:fffe") in whitelist
    assert netaddr.IPAddress("11.0.0.1") not in whitelist


def test_whitelist_from_config_list_is_parsed(start_api):
    with patch.object(Config.api, "api_client_whitelisted_ips", ["192.0.2.0/30", "2001:db8::1"]):
        parse()

    whitelist = start_api.call_args.args[0].api_client_whitelisted_ips
    assert whitelist == netaddr.IPSet(["192.0.2.0/30", "2001:db8::1"])


def test_omitted_whitelist_stays_unrestricted(start_api):
    parse()

    start_api.assert_called_once()
    assert not start_api.call_args.args[0].api_client_whitelisted_ips
