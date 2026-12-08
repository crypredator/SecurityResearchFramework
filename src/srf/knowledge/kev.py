"""Bounded offline CISA KEV subset; no target or network capability."""

import hashlib
import json
import re
import sqlite3
import unicodedata
from datetime import date, datetime

from srf.core.models import DomainModel

MAX_BYTES = 16 << 20
MAX_RECORDS = 10000
MAX_SNAPSHOTS = 8
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_CWE = re.compile(r"CWE-[0-9]{1,12}")
_VERSION = re.compile(r"[A-Za-z0-9._-]{1,64}")
_RELEASE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:[.][0-9]{1,6})?Z"
)
_DIGEST = re.compile(r"[0-9a-f]{64}")
SOURCE = "https://github.com/cisagov/kev-data"


class CatalogError(ValueError):
    """Fixed diagnostic only; never includes untrusted input."""


class Snapshot(DomainModel):
    source: str = "cisa-kev"
    source_url: str = SOURCE
    source_authenticated: bool = False
    version: str
    released: str
    digest: str
    count: int


class KevEntry(DomainModel):
    """Public catalog metadata; not evidence about an assessed application."""

    cve: str
    vendor: str
    product: str
    added: str
    due: str
    ransomware: str | None
    forensic_triage: str | None
    cwes: tuple[str, ...]
    snapshot: Snapshot
    applicability: str = "not_assessed"


def _require(condition, code="invalid_catalog"):
    if not condition:
        raise CatalogError(code)


def _unique(items):
    result = {}
    for key, value in items:
        _require(key not in result, "duplicate_key")
        result[key] = value
    return result


def _constant(_):
    raise CatalogError("invalid_catalog")


def _match(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _visible_character(c):
    # Unicode space separators are valid labels, unlike control/format chars.
    return c.isprintable() or unicodedata.category(c) == "Zs"


def _text(value, maximum, *, empty=False):
    _require(
        type(value) is str
        and len(value) <= maximum
        and (empty or bool(value.strip()))
        and all(_visible_character(c) or c in ("\r", "\n", "\t") for c in value)
    )
    return value


def _label(value):
    value = _text(value, 512)
    _require(all(_visible_character(c) for c in value))
    return value


def _date(value):
    _require(type(value) is str and len(value) == 10)
    _require(date.fromisoformat(value).isoformat() == value)
    return value


def _parse(raw, expected_digest):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "input_limit")
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None:
        _require(
            _match(expected_digest, _DIGEST) and digest == expected_digest,
            "digest_mismatch",
        )
    try:
        doc = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant
        )
        _require(type(doc) is dict)
        version, release, count = (
            doc["catalogVersion"],
            doc["dateReleased"],
            doc["count"],
        )
        _require(_match(version, _VERSION) and _match(release, _RELEASE))
        # Normalize UTC representation for chronological comparisons.
        released = datetime.fromisoformat(release).isoformat(timespec="microseconds")
        entries = doc["vulnerabilities"]
        _require(
            type(entries) is list
            and type(count) is int
            and 0 < count <= MAX_RECORDS
            and count == len(entries),
            "count_mismatch",
        )
        seen, rows = set(), []
        for record in entries:
            _require(type(record) is dict)
            cve = record["cveID"]
            _require(_match(cve, _CVE))
            _require(cve not in seen, "duplicate_cve")
            seen.add(cve)
            vendor = _label(record["vendorProject"])
            product = _label(record["product"])
            # Required schema fields are validated but free-text descriptions,
            # actions, links and notes are deliberately not retained.
            for field in ("vulnerabilityName", "shortDescription", "requiredAction"):
                _text(record[field], 16384)
            added, due = _date(record["dateAdded"]), _date(record["dueDate"])
            _require(added <= due and added <= released[:10])
            ransomware = record.get("knownRansomwareCampaignUse")
            triage = record.get("forensicTriage")
            _require(
                "knownRansomwareCampaignUse" not in record
                or ransomware in ("Known", "Unknown")
            )
            _require("forensicTriage" not in record or triage in ("Yes", "No"))
            if "notes" in record:
                _text(record["notes"], 65536, empty=True)
            cwes = record.get("cwes", [])
            _require(
                type(cwes) is list
                and len(cwes) <= 64
                and all(_match(c, _CWE) for c in cwes)
            )
            rows.append(
                (
                    digest,
                    cve,
                    vendor,
                    product,
                    added,
                    due,
                    ransomware,
                    triage,
                    json.dumps(sorted(set(cwes))),
                )
            )
        return Snapshot(
            version=version, released=released, digest=digest, count=count
        ), rows
    except CatalogError:
        raise
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise CatalogError("invalid_catalog") from None


class AdvisoryCatalog:
    """Owned in-memory SQLite store, with immutable bounded snapshot history.

    Caller supplies public catalog bytes only. Integrity digests do not
    authenticate source. No remote input, filesystem storage or matching
    to captured applications in this first slice.
    """

    def __init__(self):
        self._db = sqlite3.connect(":memory:")
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(
            """
            CREATE TABLE snapshots (
                digest TEXT PRIMARY KEY, version TEXT UNIQUE NOT NULL,
                released TEXT UNIQUE NOT NULL, count INTEGER NOT NULL
            );
            CREATE TABLE entries (
                digest TEXT NOT NULL REFERENCES snapshots(digest),
                cve TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL,
                added TEXT NOT NULL, due TEXT NOT NULL,
                ransomware TEXT, triage TEXT, cwes TEXT NOT NULL,
                PRIMARY KEY (digest, cve)
            );
            """
        )

    def close(self):
        self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def snapshots(self):
        return tuple(
            Snapshot(digest=d, version=v, released=r, count=n)
            for d, v, r, n in self._db.execute(
                "SELECT digest, version, released, count FROM snapshots "
                "ORDER BY released DESC"
            )
        )

    def import_kev(self, raw, *, expected_digest=None):
        """Atomically register a validated snapshot; reject version rollback."""
        snapshot, rows = _parse(raw, expected_digest)
        try:
            with self._db:
                # Serialize the history checks with insertion for persistent stores.
                self._db.execute("BEGIN IMMEDIATE")
                history = self.snapshots()
                for prior in history:
                    if prior.digest == snapshot.digest:
                        return prior
                    _require(prior.version != snapshot.version, "version_conflict")
                _require(
                    not history or snapshot.released > history[0].released,
                    "nonmonotonic_release",
                )
                _require(len(history) < MAX_SNAPSHOTS, "snapshot_limit")
                self._db.execute(
                    "INSERT INTO snapshots VALUES (?, ?, ?, ?)",
                    (
                        snapshot.digest,
                        snapshot.version,
                        snapshot.released,
                        snapshot.count,
                    ),
                )
                self._db.executemany(
                    "INSERT INTO entries VALUES (?,?,?,?,?,?,?,?,?)", rows
                )
        except sqlite3.Error:
            raise CatalogError("storage_failure") from None
        return snapshot

    def lookup(self, cve, *, digest=None):
        """Exact CVE membership only; absence is not evidence of safety."""
        _require(_match(cve, _CVE), "invalid_cve")
        if digest is not None:
            _require(_match(digest, _DIGEST), "invalid_digest")
        history = self.snapshots()
        snapshot = next(
            (s for s in history if digest is None or s.digest == digest), None
        )
        if snapshot is None:
            return None
        row = self._db.execute(
            "SELECT vendor, product, added, due, ransomware, triage, cwes "
            "FROM entries WHERE digest = ? AND cve = ?",
            (snapshot.digest, cve),
        ).fetchone()
        if row is None:
            return None
        return KevEntry(
            cve=cve,
            vendor=row[0],
            product=row[1],
            added=row[2],
            due=row[3],
            ransomware=row[4],
            forensic_triage=row[5],
            cwes=tuple(json.loads(row[6])),
            snapshot=snapshot,
        )
