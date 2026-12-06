import json

from test_sensitive_data import entry, raw_har

from srf.cli import main


def test_cli_exits(tmp_path, capsys):
    path = tmp_path / "local.har"
    for payload, code in [
        (raw_har([]), 0),
        (raw_har([entry(), None]), 1),
        (b"invalid", 2),
    ]:
        path.write_bytes(payload)
        assert (
            main(["http", "analyze", str(path), "--case-id", "private-marker"]) == code
        )
        out = capsys.readouterr().out
        assert "private-marker" not in out
        assert len(json.loads(out)["stages"]) == 6


def test_network_path(capsys):
    assert main(["http", "analyze", "//synthetic.invalid/share/x.har"]) == 2
    assert "network_path_not_allowed" in capsys.readouterr().out
