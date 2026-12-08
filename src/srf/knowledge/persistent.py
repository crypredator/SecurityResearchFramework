"""Explicit, local-only persistent lifecycle for trusted KEV stores."""

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import kev
from .kev import AdvisoryCatalog, CatalogError

_MAX_DB_BYTES = 128 << 20
_APPLICATION_ID = 0x5352464B  # SRFK
_SCHEMA_VERSION = 1


def _schema(db):
    return db.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()


class PersistentAdvisoryCatalog(AdvisoryCatalog):
    """Owned local database; never open untrusted or downloaded SQLite files.

    Explicit create/open, no implicit overwrite or migration. The caller must
    choose a private local path outside the repository. No network access.
    The original raw digest identifies imported bytes, not database authenticity.
    """

    def __init__(self, path, *, create=False):
        reference = AdvisoryCatalog()
        db = None
        try:
            path = Path(path)
            if create:
                # Reserve the name without truncating an existing file.
                with path.open("xb"):
                    pass
            if not path.is_file() or path.is_symlink():
                raise CatalogError("invalid_storage_path")
            if path.stat().st_size > _MAX_DB_BYTES:
                raise CatalogError("storage_limit")
            db = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA foreign_keys = ON")
            if create:
                reference._db.backup(db)
                db.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
                db.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
            if (
                db.execute("PRAGMA application_id").fetchone()[0] != _APPLICATION_ID
                or db.execute("PRAGMA user_version").fetchone()[0] != _SCHEMA_VERSION
                or _schema(db) != _schema(reference._db)
            ):
                raise CatalogError("unsupported_storage_schema")
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            max_pages = _MAX_DB_BYTES // page_size
            if db.execute("PRAGMA page_count").fetchone()[0] > max_pages:
                raise CatalogError("storage_limit")
            db.execute(f"PRAGMA max_page_count = {max_pages}")
            # Validate against one consistent view, including concurrent readers.
            with db:
                db.execute("BEGIN")
                if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                    raise CatalogError("storage_corrupt")
                if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise CatalogError("storage_corrupt")
                if (
                    db.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
                    > kev.MAX_SNAPSHOTS
                ):
                    raise CatalogError("storage_limit")
                if (
                    db.execute(
                        "SELECT 1 FROM snapshots s WHERE typeof(s.count) != 'integer' "
                        "OR s.count < 1 OR s.count > ? OR s.count != "
                        "(SELECT COUNT(*) FROM entries e WHERE e.digest = s.digest) "
                        "LIMIT 1",
                        (kev.MAX_RECORDS,),
                    ).fetchone()
                    is not None
                ):
                    raise CatalogError("storage_corrupt")
            self._db = db
        except (OSError, sqlite3.Error, TypeError, ValueError) as exc:
            if db is not None:
                db.close()
            if isinstance(exc, CatalogError):
                raise
            raise CatalogError("storage_failure") from None
        finally:
            reference.close()

    def import_file(self, path, *, expected_digest=None):
        """Bounded, explicit import of a caller-selected local public JSON file."""
        try:
            path = Path(path)
            if not path.is_file():
                raise CatalogError("invalid_input_path")
            with path.open("rb") as stream:
                raw = stream.read(kev.MAX_BYTES + 1)
        except (OSError, TypeError, ValueError) as exc:
            if isinstance(exc, CatalogError):
                raise
            raise CatalogError("input_failure") from None
        return self.import_kev(raw, expected_digest=expected_digest)

    def freshness(self, *, now: datetime, max_age: timedelta) -> str:
        """Explicit policy, no system-clock assumption or implicit default.

        Freshness is release-age only, not a check for newer upstream versions.
        """
        if (
            not isinstance(now, datetime)
            or now.utcoffset() is None
            or not isinstance(max_age, timedelta)
            or max_age < timedelta(0)
        ):
            raise CatalogError("invalid_freshness_policy")
        history = self.snapshots()
        if not history:
            return "empty"
        released = datetime.fromisoformat(history[0].released)
        age = now.astimezone(timezone.utc) - released
        if age < timedelta(0):
            return "future_release"
        return "fresh" if age <= max_age else "stale"
