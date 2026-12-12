"""Release packaging configuration: explicit package discovery and data policy."""

import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_package_discovery_is_explicit():
    with (ROOT / "pyproject.toml").open("rb") as handle:
        setuptools = tomllib.load(handle)["tool"]["setuptools"]
    assert setuptools["packages"]["find"] == {
        "where": ["src"],
        "include": ["srf", "srf.*"],
        "namespaces": False,
    }
    assert setuptools["include-package-data"] is False


@pytest.mark.parametrize(
    "relative",
    [
        "srf",
        "srf/analyzers",
        "srf/core",
        "srf/engines",
        "srf/gui",
        "srf/integrations",
        "srf/integrations/http",
        "srf/knowledge",
        "srf/storage",
    ],
)
def test_current_package_has_initializer(relative):
    assert (ROOT / "src" / relative / "__init__.py").is_file()
