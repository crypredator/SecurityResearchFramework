"""Local advisory knowledge, distinct from application vulnerability findings."""

from .kev import AdvisoryCatalog, CatalogError, KevEntry, Snapshot
from .persistent import PersistentAdvisoryCatalog
from .structured import (
    Advisory,
    AdvisoryError,
    Applicability,
    Outcome,
    Reason,
    SoftwareIdentity,
    evaluate,
    parse_cve,
    parse_ghsa,
)

__all__ = [
    "Advisory",
    "AdvisoryCatalog",
    "AdvisoryError",
    "Applicability",
    "CatalogError",
    "KevEntry",
    "Outcome",
    "PersistentAdvisoryCatalog",
    "Reason",
    "Snapshot",
    "SoftwareIdentity",
    "evaluate",
    "parse_cve",
    "parse_ghsa",
]
