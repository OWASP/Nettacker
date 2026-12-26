"""Checks that the built source package ships the tests/ tree."""

from __future__ import annotations

import io
import os
import tarfile
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def dist_dir() -> Path:
    return Path(os.environ.get("DIST_DIR", PROJECT_ROOT / "dist"))


def source_archives(directory: Path) -> list[Path]:
    return sorted(directory.glob("*.tar.gz"))


def collect_test_modules(members: list[str]) -> list[str]:
    """Return the test modules inside tests/, not the directory entry or __init__."""
    return [
        name
        for name in members
        if "/tests/" in name and name.endswith(".py") and Path(name).name.startswith("test_")
    ]


def _write_archive(path: Path, names: list[str]) -> Path:
    with tarfile.open(path, "w:gz") as archive:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 0
            archive.addfile(info, io.BytesIO(b""))
    return path


@pytest.fixture
def source_archive() -> Path:
    directory = dist_dir()
    archives = source_archives(directory)
    if len(archives) != 1:
        pytest.skip(
            f"expected exactly one source archive in {directory}/ "
            f"(found {len(archives)}); run `make package` first"
        )
    return archives[0]


def test_source_package_includes_tests(source_archive: Path) -> None:
    with tarfile.open(source_archive, "r:gz") as archive:
        members = archive.getnames()

    test_members = [name for name in members if "/tests/" in name]
    assert test_members, f"package is missing tests/: {source_archive}"

    assert collect_test_modules(members), (
        "package ships tests/ but no test module: the directory entry and "
        f"__init__.py alone do not prove the tests are in it: {source_archive}"
    )


def test_directory_entry_alone_is_not_a_test(tmp_path: Path) -> None:
    archive_path = _write_archive(
        tmp_path / "nettacker-0.0.0.tar.gz",
        ["nettacker-0.0.0/tests/", "nettacker-0.0.0/tests/__init__.py"],
    )
    with tarfile.open(archive_path, "r:gz") as archive:
        assert collect_test_modules(archive.getnames()) == []


def test_nested_test_module_is_found(tmp_path: Path) -> None:
    archive_path = _write_archive(
        tmp_path / "nettacker-0.0.0.tar.gz",
        [
            "nettacker-0.0.0/tests/",
            "nettacker-0.0.0/tests/__init__.py",
            "nettacker-0.0.0/tests/unit/test_package_validation.py",
        ],
    )
    with tarfile.open(archive_path, "r:gz") as archive:
        assert collect_test_modules(archive.getnames()) == [
            "nettacker-0.0.0/tests/unit/test_package_validation.py"
        ]
