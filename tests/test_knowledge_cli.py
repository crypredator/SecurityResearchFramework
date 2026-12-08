"""CLI for explicit offline KEV snapshot maintenance."""

import json

from test_kev_catalog import raw

from srf.cli import main


def test_catalog_cli_lifecycle(tmp_path, capsys):
    db = str(tmp_path / "catalog.sqlite")
    feed = tmp_path / "feed.json"
    feed.write_bytes(raw())

    def call(*args, expected=0):
        assert main(["knowledge", *args]) == expected
        return json.loads(capsys.readouterr().out)

    assert call("create", db)["remaining_slots"] == 8
    assert call("create", db, expected=2)["status"] == "failed"
    assert call("status", db, "--max-age-days", "7")["freshness"] == "empty"
    rejected = call("import", db, str(feed), "--expected-digest", "0" * 64, expected=2)
    assert rejected["diagnostics"][0]["code"] == "digest_mismatch"
    snap = call("import", db, str(feed))["snapshot"]
    assert snap["count"] == 1 and not snap["source_authenticated"]
    status = call("status", db, "--max-age-days", "36500")
    assert status["remaining_slots"] == 7
    assert status["snapshots"] == [snap]
    item = call("lookup", db, "CVE-2099-0001")
    assert item["entry"]["snapshot"] == snap
    assert item["applicability"] == "not_assessed"
    assert call("lookup", db, "CVE-2099-0002")["entry"] is None
    assert call("status", db, "--max-age-days", "-1", expected=2)["status"] == "failed"


def test_reject_network_path_without_open(monkeypatch, capsys):
    from srf import cli

    monkeypatch.setattr(cli, "_is_network_path", lambda _: True)
    assert main(["knowledge", "create", "not-local.sqlite"]) == 2
    assert json.loads(capsys.readouterr().out)["diagnostics"][0]["code"] == (
        "network_path_not_allowed"
    )
