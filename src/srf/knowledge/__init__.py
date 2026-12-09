"""Local advisory knowledge, distinct from application vulnerability findings."""

from .cpe_names import CpeNameError
from .cpe_names import Relation as CpeRelation
from .cpe_names import compare_names as compare_cpe_names
from .cpe_names import parse_name as parse_cpe_name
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
    "CpeNameError",
    "CpeRelation",
    "KevEntry",
    "Outcome",
    "PersistentAdvisoryCatalog",
    "Reason",
    "Snapshot",
    "SoftwareIdentity",
    "compare_cpe_names",
    "evaluate",
    "parse_cpe_name",
    "parse_cve",
    "parse_ghsa",
]
