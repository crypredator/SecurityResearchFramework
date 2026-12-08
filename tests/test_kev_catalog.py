"""Synthetic offline catalog controls, never target/application findings."""

import hashlib
import json
import socket

import pytest

from srf.knowledge import AdvisoryCatalog, CatalogError, kev


def document(version="2026.01.01", release="2026-01-01T10:00:00.000Z"):
    return {
        "title": "Synthetic test catalog",
        "catalogVersion": version,
        "dateReleased": release,
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": "CVE-2099-0001",
                "vendorProject": "Fixture vendor",
                "product": "Fixture product",
                "vulnerabilityName": "Synthetic title",
                "dateAdded": "2026-01-01",
                "dueDate": "2026-01-21",
                "shortDescription": "SYNTHETIC_TEXT_NOT_STORED",
                "requiredAction": "Apply vendor guidance.",
                "knownRansomwareCampaignUse": "Unknown",
                "forensicTriage": "No",
                "notes": "",
                "cwes": ["CWE-79", "CWE-79", "CWE-89"],
            }
        ],
    }


def raw(doc=None):
    return json.dumps(document() if doc is None else doc).encode()


def test_import_lookup_and_integrity(monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    data = raw()
    digest = hashlib.sha256(data).hexdigest()
    with AdvisoryCatalog() as store:
        snap = store.import_kev(data, expected_digest=digest)
        assert snap.count == 1 and snap.digest == digest
        assert snap.source == "cisa-kev" and not snap.source_authenticated
        assert store.import_kev(data) == snap
        assert store.snapshots() == (snap,)
        item = store.lookup("CVE-2099-0001")
        assert item.snapshot == snap and item.applicability == "not_assessed"
        assert item.cwes == ("CWE-79", "CWE-89")
        assert item.ransomware == "Unknown" and item.forensic_triage == "No"
        assert "SYNTHETIC_TEXT_NOT_STORED" not in item.model_dump_json()
        assert store.lookup("CVE-2099-0002") is None
        assert store.lookup("CVE-2099-0001", digest="0" * 64) is None


def test_new_version_retains_previous_membership():
    with AdvisoryCatalog() as store:
        first = store.import_kev(raw())
        updated = document("2026.01.02", "2026-01-02T10:00:00Z")
        updated["vulnerabilities"][0]["cveID"] = "CVE-2099-0002"
        second = store.import_kev(raw(updated))
        assert store.snapshots() == (second, first)
        assert store.lookup("CVE-2099-0001") is None
        assert store.lookup("CVE-2099-0001", digest=first.digest).snapshot == first
        assert store.lookup("CVE-2099-0002").snapshot == second
        assert store.import_kev(raw()) == first
        assert store.snapshots()[0] == second


@pytest.mark.parametrize(
    "changes, code",
    [
        ({"count": True}, "count_mismatch"),
        ({"count": 0}, "count_mismatch"),
        ({"count": 2}, "count_mismatch"),
        ({"catalogVersion": "bad version"}, "invalid_catalog"),
        ({"dateReleased": "2026-02-31T10:00:00Z"}, "invalid_catalog"),
        ({"dateReleased": "2026-01-01T10:00:00"}, "invalid_catalog"),
        ({"vulnerabilities": {}}, "count_mismatch"),
    ],
)
def test_bad_root_is_atomic(changes, code):
    with AdvisoryCatalog() as store:
        previous = store.import_kev(raw())
        doc = document("2026.01.02", "2026-01-02T10:00:00Z")
        doc.update(changes)
        with pytest.raises(CatalogError, match=code):
            store.import_kev(raw(doc))
        assert store.snapshots() == (previous,)


@pytest.mark.parametrize(
    "changes",
    [
        {"cveID": "CVE-2099-1"},
        {"cveID": "CVE-2099-0001 OR 1=1"},
        {"vendorProject": ""},
        {"product": ["bad"]},
        {"shortDescription": None},
        {"dueDate": "2025-01-01"},
        {"dateAdded": "2026-12-01"},
        {"dateAdded": "2026-02-31"},
        {"knownRansomwareCampaignUse": "yes"},
        {"forensicTriage": None},
        {"cwes": ["not-cwe"]},
        {"cwes": "CWE-79"},
        {"notes": 1},
    ],
)
def test_invalid_record(changes):
    doc = document()
    doc["vulnerabilities"][0].update(changes)
    with AdvisoryCatalog() as store:
        with pytest.raises(CatalogError, match="invalid_catalog"):
            store.import_kev(raw(doc))
        assert not store.snapshots()


def test_optional_metadata_absence_is_unknown():
    doc = document()
    for field in ("knownRansomwareCampaignUse", "forensicTriage", "cwes", "notes"):
        del doc["vulnerabilities"][0][field]
    with AdvisoryCatalog() as store:
        store.import_kev(raw(doc))
        item = store.lookup("CVE-2099-0001")
        assert item.ransomware is None and item.forensic_triage is None
        assert item.cwes == ()


def test_duplicate_cve_rejected():
    doc = document()
    doc["vulnerabilities"] *= 2
    doc["count"] = 2
    with AdvisoryCatalog() as store:
        with pytest.raises(CatalogError, match="duplicate_cve"):
            store.import_kev(raw(doc))
        assert not store.snapshots()


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not-json",
        bytes([255]),
        b'{"a":NaN}',
        b'{"catalogVersion":"a","catalogVersion":"b"}',
        b"[" * 3000 + b"]" * 3000,
    ],
)
def test_malformed_input(data):
    with AdvisoryCatalog() as store:
        with pytest.raises(CatalogError):
            store.import_kev(data)
        assert not store.snapshots()


def test_size_and_digest_guard(monkeypatch):
    with AdvisoryCatalog() as store:
        with pytest.raises(CatalogError, match="digest_mismatch"):
            store.import_kev(raw(), expected_digest="0" * 64)
        monkeypatch.setattr(kev, "MAX_BYTES", 1)
        with pytest.raises(CatalogError, match="input_limit"):
            store.import_kev(raw())
        assert not store.snapshots()


def test_version_and_rollback_guards():
    with AdvisoryCatalog() as store:
        original = store.import_kev(raw())
        with pytest.raises(CatalogError, match="version_conflict"):
            store.import_kev(raw(document(release="2026-01-02T10:00:00Z")))
        with pytest.raises(CatalogError, match="nonmonotonic_release"):
            store.import_kev(raw(document("other")))
        assert store.snapshots() == (original,)


def test_snapshot_budget(monkeypatch):
    with AdvisoryCatalog() as store:
        first = store.import_kev(raw())
        monkeypatch.setattr(kev, "MAX_SNAPSHOTS", 1)
        with pytest.raises(CatalogError, match="snapshot_limit"):
            store.import_kev(raw(document("other", "2026-01-02T10:00:00Z")))
        assert store.snapshots() == (first,)


def test_transaction_rolls_back_on_insert_failure():
    with AdvisoryCatalog() as store:
        store._db.execute(
            "CREATE TRIGGER reject_insert BEFORE INSERT ON entries "
            "BEGIN SELECT RAISE(ABORT, 'fixture'); END;"
        )
        with pytest.raises(CatalogError, match="storage_failure"):
            store.import_kev(raw())
        assert not store.snapshots()


@pytest.mark.parametrize(
    "value", ["cve-2099-0001", "CVE-2099-0001' OR 1=1", None, True]
)
def test_lookup_requires_exact_identifier(value):
    with AdvisoryCatalog() as store:
        store.import_kev(raw())
        with pytest.raises(CatalogError, match="invalid_cve"):
            store.lookup(value)


def test_unknown_future_fields_are_not_retained():
    doc = document()
    doc["unrecognized"] = "PRIVATE_MARKER"
    doc["vulnerabilities"][0]["unrecognized"] = "PRIVATE_MARKER"
    with AdvisoryCatalog() as store:
        store.import_kev(raw(doc))
        item = store.lookup("CVE-2099-0001")
        assert "PRIVATE_MARKER" not in item.model_dump_json()
