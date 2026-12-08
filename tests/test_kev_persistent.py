"""Offline persistent catalog lifecycle controls."""

import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from test_kev_catalog import document, raw

from srf.knowledge import CatalogError, PersistentAdvisoryCatalog


def test_reopen_and_history(tmp_path):
    path = tmp_path / "catalog.sqlite"
    with PersistentAdvisoryCatalog(path, create=True) as db:
        first = db.import_kev(raw())
        second = db.import_kev(raw(document("v2", "2026-01-02T10:00:00Z")))
    with PersistentAdvisoryCatalog(path) as db:
        assert db.snapshots() == (second, first)
        assert db.lookup("CVE-2099-0001", digest=first.digest).snapshot == first
        assert db.import_kev(raw()) == first
        with pytest.raises(CatalogError, match="nonmonotonic_release"):
            db.import_kev(raw(document("other")))
    assert b"SYNTHETIC_TEXT_NOT_STORED" not in path.read_bytes()


def test_explicit_creation_no_overwrite(tmp_path):
    path = tmp_path / "catalog.sqlite"
    with pytest.raises(CatalogError):
        PersistentAdvisoryCatalog(path)
    assert not path.exists()
    with PersistentAdvisoryCatalog(path, create=True) as db:
        first = db.import_kev(raw())
    with pytest.raises(CatalogError):
        PersistentAdvisoryCatalog(path, create=True)
    with PersistentAdvisoryCatalog(path) as db:
        assert db.snapshots() == (first,)


def test_refuse_foreign_database(tmp_path):
    path = tmp_path / "other.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE unrelated (id INTEGER)")
    db.close()
    with pytest.raises(CatalogError, match="unsupported_storage_schema"):
        PersistentAdvisoryCatalog(path)


def test_refuse_modified_schema(tmp_path):
    path = tmp_path / "catalog.sqlite"
    with PersistentAdvisoryCatalog(path, create=True):
        pass
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE extra (id INTEGER)")
    db.close()
    with pytest.raises(CatalogError, match="unsupported_storage_schema"):
        PersistentAdvisoryCatalog(path)


def test_refuse_corrupt_count(tmp_path):
    path = tmp_path / "catalog.sqlite"
    with PersistentAdvisoryCatalog(path, create=True) as db:
        db.import_kev(raw())
    with sqlite3.connect(path) as db:
        db.execute("UPDATE snapshots SET count=2")
    db.close()
    with pytest.raises(CatalogError, match="storage_corrupt"):
        PersistentAdvisoryCatalog(path)


def test_file_import_digest_and_limit(tmp_path, monkeypatch):
    from srf.knowledge import kev

    source = tmp_path / "feed.json"
    data = raw()
    source.write_bytes(data)
    with PersistentAdvisoryCatalog(tmp_path / "catalog.sqlite", create=True) as db:
        with pytest.raises(CatalogError, match="digest_mismatch"):
            db.import_file(source, expected_digest="0" * 64)
        assert not db.snapshots()
        snap = db.import_file(source, expected_digest=hashlib.sha256(data).hexdigest())
        assert not snap.source_authenticated
        monkeypatch.setattr(kev, "MAX_BYTES", 1)
        with pytest.raises(CatalogError, match="input_limit"):
            db.import_file(source)
        assert db.snapshots() == (snap,)


def test_freshness_policy(tmp_path):
    now = datetime(2026, 1, 2, 10, tzinfo=timezone.utc)
    with PersistentAdvisoryCatalog(tmp_path / "catalog.sqlite", create=True) as db:
        assert db.freshness(now=now, max_age=timedelta(days=1)) == "empty"
        db.import_kev(raw())
        assert db.freshness(now=now, max_age=timedelta(days=1)) == "fresh"
        assert db.freshness(now=now, max_age=timedelta(hours=23)) == "stale"
        assert (
            db.freshness(now=now - timedelta(days=2), max_age=timedelta(days=1))
            == "future_release"
        )
        with pytest.raises(CatalogError, match="invalid_freshness_policy"):
            db.freshness(now=now.replace(tzinfo=None), max_age=timedelta(days=1))
        with pytest.raises(CatalogError, match="invalid_freshness_policy"):
            db.freshness(now=now, max_age=timedelta(days=-1))


def test_two_connections_observe_same_history(tmp_path):
    path = tmp_path / "catalog.sqlite"
    with PersistentAdvisoryCatalog(path, create=True) as first:
        with PersistentAdvisoryCatalog(path) as second:
            snap = first.import_kev(raw())
            assert second.import_kev(raw()) == snap
            later = second.import_kev(raw(document("v2", "2026-01-02T10:00:00Z")))
            assert first.snapshots() == (later, snap)


def test_public_feed_unicode_space_compatibility(tmp_path):
    doc = document()
    doc["vulnerabilities"][0]["product"] = "Example\u202fProduct"
    doc["vulnerabilities"][0]["vulnerabilityName"] = "Example\u202fTitle"
    with PersistentAdvisoryCatalog(tmp_path / "catalog.sqlite", create=True) as db:
        db.import_kev(raw(doc))
        assert db.lookup("CVE-2099-0001").product == "Example\u202fProduct"


@pytest.mark.parametrize("bad", ["\u202e", "\u200b", "\x00", "\n", "\u2028"])
def test_label_rejects_control_and_line_separators(tmp_path, bad):
    doc = document()
    doc["vulnerabilities"][0]["product"] = "A" + bad + "B"
    with PersistentAdvisoryCatalog(tmp_path / "catalog.sqlite", create=True) as db:
        with pytest.raises(CatalogError, match="invalid_catalog"):
            db.import_kev(raw(doc))
        assert not db.snapshots()
