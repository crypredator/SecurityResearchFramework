import subprocess
import sys
from importlib.metadata import version

import pytest


@pytest.mark.parametrize(
    ("flag", "expected"),
    [("--help", "--version"), ("--version", f"srf {version('srf')}")],
)
def test_module_cli(flag, expected):
    result = subprocess.run(
        [sys.executable, "-m", "srf", flag], capture_output=True, text=True, check=True
    )
    assert expected in result.stdout
