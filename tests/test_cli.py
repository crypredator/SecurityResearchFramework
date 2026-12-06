import json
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


def test_http_inventory_explicit_har_budget(tmp_path):
    har = tmp_path / "synthetic.har"
    har.write_bytes(b'{"log":{"version":"1.2","entries":[]}}' + b" " * (9 << 20))
    command = [sys.executable, "-m", "srf", "http", "inventory", str(har)]
    default = subprocess.run(command, capture_output=True, text=True)
    assert default.returncode in (0, 1)
    assert json.loads(default.stdout)["status"] != "failed"
    smaller = subprocess.run(
        [*command, "--max-har-mib", "8"], capture_output=True, text=True
    )
    assert smaller.returncode == 2
    assert "artifact_limit" in smaller.stdout


@pytest.mark.parametrize("value", ["0", "65", "-1"])
def test_http_inventory_rejects_outside_hard_budget(value):
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "srf",
            "http",
            "inventory",
            "unused.har",
            "--max-har-mib",
            value,
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "invalid choice" in result.stderr


def test_http_inventory_default_boundary_and_explicit_larger_budget(tmp_path):
    har = tmp_path / "synthetic.har"
    prefix = b'{"log":{"version":"1.2","entries":[]}}'
    har.write_bytes(prefix + b" " * ((32 << 20) - len(prefix)))
    command = [sys.executable, "-m", "srf", "http", "inventory", str(har)]
    at_limit = subprocess.run(command, capture_output=True, text=True)
    assert at_limit.returncode in (0, 1)
    assert json.loads(at_limit.stdout)["status"] != "failed"
    with har.open("ab") as stream:
        stream.write(b" ")
    above_limit = subprocess.run(command, capture_output=True, text=True)
    assert above_limit.returncode == 2
    assert "artifact_limit" in above_limit.stdout
    explicit = subprocess.run(
        [*command, "--max-har-mib", "64"], capture_output=True, text=True
    )
    assert explicit.returncode in (0, 1)
    assert json.loads(explicit.stdout)["status"] != "failed"


def test_import_options_default_and_absolute_har_ceiling():
    from pydantic import ValidationError

    from srf.integrations.http.models import ImportLimits, ImportOptions

    assert ImportLimits().max_bytes == 32 << 20
    assert ImportOptions().max_bytes == 32 << 20
    assert ImportOptions(max_bytes=8 << 20).max_bytes == 8 << 20
    assert ImportOptions(max_bytes=64 << 20).max_bytes == 64 << 20
    with pytest.raises(ValidationError):
        ImportOptions(max_bytes=(64 << 20) + 1)
