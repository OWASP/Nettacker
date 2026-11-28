"""Session fixtures for the docker compose lab."""

from __future__ import annotations

import pytest

from tests.integration.common import target_port, wait_for_port


@pytest.fixture(scope="session")
def ssh_port() -> int:
    return target_port("NETTACKER_IT_SSH_PORT", 12222)


@pytest.fixture(scope="session")
def ssh_fixed_port() -> int:
    return target_port("NETTACKER_IT_SSH_FIXED_PORT", 12223)


@pytest.fixture(scope="session")
def vite_port() -> int:
    return target_port("NETTACKER_IT_VITE_PORT", 15173)


@pytest.fixture(scope="session")
def vite_fixed_port() -> int:
    return target_port("NETTACKER_IT_VITE_FIXED_PORT", 15174)


@pytest.fixture(scope="session")
def struts_port() -> int:
    return target_port("NETTACKER_IT_STRUTS_PORT", 18080)


@pytest.fixture(scope="session")
def struts_fixed_port() -> int:
    return target_port("NETTACKER_IT_STRUTS_FIXED_PORT", 18081)


@pytest.fixture(scope="session")
def lab(
    ssh_port: int,
    ssh_fixed_port: int,
    vite_port: int,
    vite_fixed_port: int,
    struts_port: int,
    struts_fixed_port: int,
) -> None:
    """Fail fast when the compose lab is not up."""
    for port in (
        ssh_port,
        ssh_fixed_port,
        vite_port,
        vite_fixed_port,
        struts_port,
        struts_fixed_port,
    ):
        wait_for_port(port)
