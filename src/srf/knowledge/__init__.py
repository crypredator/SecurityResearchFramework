"""Local advisory knowledge, distinct from application vulnerability findings."""

from .cpe_names import CpeNameError
from .cpe_names import Relation as CpeRelation
from .cpe_names import compare_names as compare_cpe_names
from .cpe_names import parse_name as parse_cpe_name
from .cpe_sources import (
    CpeEvaluation,
    CpeSource,
    CpeSourceSet,
    SourceIssue,
    SourceKind,
    evaluate_advisory_cpe,
    parse_cve_cpe_sources,
    parse_nvd_cpe_sources,
)
from .cpe_tree_engine import Applicability as CpeApplicability
from .cpe_tree_engine import Asset as CpeAsset
from .cpe_tree_engine import Inventory as CpeInventory
from .cpe_tree_engine import Scheme as CpeVersionScheme
from .evidence_provenance import resolve_evidence_provenance
from .kev import AdvisoryCatalog, CatalogError, KevEntry, Snapshot
from .persistent import PersistentAdvisoryCatalog
from .provenance_models import (
    EvidenceProvenanceItem,
    ProvenanceError,
    ProvenanceQuery,
    ProvenanceReport,
)
from .rule_evidence import evaluate_rule_evidence
from .rule_evidence_adapter import evaluate_registered_rule_evidence
from .rule_evidence_models import (
    AlternativeAssertion,
    EvidenceBinding,
    EvidenceReferenceSet,
    RegisteredRuleEvidenceInput,
    RequirementAssertion,
    RuleEvidenceAssessment,
    RuleEvidenceError,
    RuleEvidenceInput,
    RuleEvidenceSpec,
)
from .rule_registry import (
    RuleDescriptor,
    RuleRecord,
    RuleRegistry,
    RuleRegistryError,
    descriptor_digest,
)
from .scope_import import (
    AcceptedScope,
    ExchangeScope,
    ImportScopeReport,
    accept_import_scope,
    classify_import_scope,
)
from .scope_matcher import match_scope, scope_manifest_digest
from .scope_models import ScopeError, ScopeManifest, ScopeMatch, ScopeRule
from .source_replay import SourceReplayError, SourceReplayReport, verify_import_replay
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
    "CpeApplicability",
    "CpeAsset",
    "CpeEvaluation",
    "CpeInventory",
    "CpeNameError",
    "CpeSource",
    "CpeSourceSet",
    "CpeVersionScheme",
    "CpeRelation",
    "KevEntry",
    "Outcome",
    "PersistentAdvisoryCatalog",
    "Reason",
    "AlternativeAssertion",
    "EvidenceBinding",
    "EvidenceProvenanceItem",
    "ProvenanceError",
    "ProvenanceQuery",
    "ProvenanceReport",
    "resolve_evidence_provenance",
    "SourceReplayError",
    "SourceReplayReport",
    "verify_import_replay",
    "EvidenceReferenceSet",
    "RequirementAssertion",
    "RegisteredRuleEvidenceInput",
    "RuleEvidenceAssessment",
    "RuleEvidenceError",
    "RuleEvidenceInput",
    "RuleEvidenceSpec",
    "RuleDescriptor",
    "RuleRecord",
    "RuleRegistry",
    "RuleRegistryError",
    "AcceptedScope",
    "ExchangeScope",
    "ImportScopeReport",
    "accept_import_scope",
    "classify_import_scope",
    "ScopeError",
    "ScopeManifest",
    "ScopeMatch",
    "ScopeRule",
    "Snapshot",
    "SoftwareIdentity",
    "SourceIssue",
    "SourceKind",
    "compare_cpe_names",
    "descriptor_digest",
    "evaluate",
    "evaluate_advisory_cpe",
    "evaluate_rule_evidence",
    "evaluate_registered_rule_evidence",
    "match_scope",
    "scope_manifest_digest",
    "parse_cpe_name",
    "parse_cve",
    "parse_cve_cpe_sources",
    "parse_nvd_cpe_sources",
    "parse_ghsa",
]
