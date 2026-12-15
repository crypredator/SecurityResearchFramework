"""Typed local inputs and privacy-safe outputs for conditional premise comparison.

Premise values exist only in the in-memory input. They are never serialized.
This contract compares accepted fixture contexts; it does not authenticate
policy truth, establish causality, or confirm a vulnerability.
"""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.rule_registry import Alternative, Requirement, Revision

MAX_SCENARIOS = 8
MAX_PREMISE_FIELDS = 24
MAX_PREMISE_VALUE_CHARS = 256
MAX_NATIVE_EVIDENCE_IDS = 64
MAX_COMPARISONS = MAX_SCENARIOS * (MAX_SCENARIOS - 1) // 2

PolicyReadRule = Literal[
    "I01.owner-only-read.v1",
    "I02.privileged-read.v1",
    "I03.protected-field-read.v1",
    "D01.restricted-credential-read.v1",
]
PremiseField = Literal[
    "tenant",
    "subject_tenant",
    "resource_tenant",
    "effective_subject",
    "delegation",
    "policy_version",
    "resource_field",
    "resource_id",
    "resource_numeric_domain",
    "protected_field",
    "protected_value",
    "owner",
    "effective_role",
    "allowed_role",
    "denied_role",
    "authenticated",
    "single_effective_role",
    "operation_policy",
    "excluded_subject",
    "classification",
    "sensitive_evidence_id",
    "sensitive_ordinal",
    "detector_version",
    "ruleset_version",
]
NativeOutcome = Literal[
    "blocked", "context_required", "inconclusive", "evidence_satisfied", "refuted"
]
PremiseDocumentStatus = Literal[
    "parsed", "not_provided", "unaccepted", "blocked", "invalid"
]
NativeDiagnostic = Literal[
    "INCOMPLETE_IMPORT",
    "SCOPE_NOT_FULLY_MATCHED",
    "SELECTION_MISMATCH",
    "context_missing",
    "context_unaccepted",
    "invalid_input",
    "invalid_config",
    "incomplete_capture",
    "scope_mismatch",
    "coverage_missing",
    "delivery_unproven",
    "limit_reached",
    "assessment_mismatch",
    "provenance_conflict",
    "native_proof_unavailable",
    "projection_context_mismatch",
    "record_context_mismatch",
    "sensitive_evidence_unproven",
    "shape_mismatch",
    "dependency_error",
    "protected_state_disclosed",
    "restricted_credential_disclosed",
    "owner_authorized",
    "role_authorized",
]
OutcomeRelation = Literal[
    "same_outcome",
    "support_to_refutation",
    "refutation_to_support",
    "support_to_unresolved",
    "unresolved_to_support",
    "refutation_to_unresolved",
    "unresolved_to_refutation",
    "blocked_vs_evaluated",
    "unresolved_vs_unresolved",
]
PremiseInterpretation = Literal[
    "SEMANTICALLY_EQUIVALENT_CONTEXTS",
    "PREMISE_CHANGE_WITH_STABLE_OUTCOME",
    "SINGLE_PREMISE_CHANGE_ASSOCIATED_WITH_OUTCOME_CHANGE",
    "MULTIPLE_PREMISE_CHANGES_ASSOCIATED_WITH_OUTCOME_CHANGE",
    "OUTCOME_VARIATION_WITHOUT_PREMISE_CHANGE",
    "UNRESOLVED_COMPARISON",
]
ReasoningConclusion = Literal[
    "BLOCKED",
    "UNRESOLVED",
    "CONDITIONAL_SUPPORT",
    "CONDITIONAL_REFUTATION",
    "CONTEXT_DEPENDENT",
]

_FIELDS = {
    "I01.owner-only-read.v1": frozenset(
        {
            "tenant",
            "subject_tenant",
            "resource_tenant",
            "effective_subject",
            "delegation",
            "policy_version",
            "resource_field",
            "resource_id",
            "resource_numeric_domain",
            "protected_field",
            "protected_value",
            "owner",
        }
    ),
    "I02.privileged-read.v1": frozenset(
        {
            "tenant",
            "subject_tenant",
            "resource_tenant",
            "effective_subject",
            "delegation",
            "policy_version",
            "resource_field",
            "resource_id",
            "resource_numeric_domain",
            "protected_field",
            "protected_value",
            "effective_role",
            "allowed_role",
            "denied_role",
            "authenticated",
            "single_effective_role",
            "operation_policy",
        }
    ),
    "I03.protected-field-read.v1": frozenset(
        {
            "tenant",
            "subject_tenant",
            "resource_tenant",
            "effective_subject",
            "delegation",
            "policy_version",
            "resource_field",
            "resource_id",
            "resource_numeric_domain",
            "protected_field",
            "protected_value",
            "effective_role",
            "allowed_role",
            "denied_role",
            "authenticated",
            "single_effective_role",
            "operation_policy",
        }
    ),
    "D01.restricted-credential-read.v1": frozenset(
        {
            "tenant",
            "subject_tenant",
            "resource_tenant",
            "effective_subject",
            "delegation",
            "policy_version",
            "resource_field",
            "resource_id",
            "resource_numeric_domain",
            "owner",
            "excluded_subject",
            "classification",
            "protected_field",
            "sensitive_evidence_id",
            "sensitive_ordinal",
            "detector_version",
            "ruleset_version",
            "operation_policy",
        }
    ),
}


def _field_vector(rule_id, parsed_fields):
    # Legacy pure inputs/reports have an entire old field vector. New
    # adapters always supply the extended vector, including unspecified.
    # Do not compare mixed-length vectors or invent missing authority.
    fields = _FIELDS[rule_id]
    if any("resource_numeric_domain" in names for names in parsed_fields):
        return fields
    return fields - {"resource_numeric_domain"}


_BLOCKED = frozenset(
    {"INCOMPLETE_IMPORT", "SCOPE_NOT_FULLY_MATCHED", "SELECTION_MISMATCH"}
)
_CONTEXT_REQUIRED = frozenset({"context_missing", "context_unaccepted"})
_INCONCLUSIVE = frozenset(
    {
        "invalid_input",
        "invalid_config",
        "incomplete_capture",
        "scope_mismatch",
        "coverage_missing",
        "delivery_unproven",
        "limit_reached",
        "assessment_mismatch",
        "provenance_conflict",
        "native_proof_unavailable",
        "projection_context_mismatch",
        "record_context_mismatch",
        "sensitive_evidence_unproven",
        "shape_mismatch",
        "dependency_error",
    }
)
_POSITIVE = {
    "I01.owner-only-read.v1": "protected_state_disclosed",
    "I02.privileged-read.v1": "protected_state_disclosed",
    "I03.protected-field-read.v1": "protected_state_disclosed",
    "D01.restricted-credential-read.v1": "restricted_credential_disclosed",
}
_NEGATIVE = {
    "I01.owner-only-read.v1": "owner_authorized",
    "I02.privileged-read.v1": "role_authorized",
    "I03.protected-field-read.v1": "role_authorized",
    "D01.restricted-credential-read.v1": "owner_authorized",
}


class PolicyPremiseReasoningError(ValueError):
    """Fixed diagnostic only; never expose premise values or context bytes."""


class PremiseValue(DomainModel):
    field: PremiseField
    # Context identifiers, roles and protected values may be sensitive. The
    # algorithm compares this value in memory; it is never part of model output.
    value: str | int | bool = Field(exclude=True, repr=False)

    @field_validator("value", mode="before")
    @classmethod
    def bounded_exact_scalar(cls, value):
        if type(value) not in (str, int, bool):
            raise ValueError("invalid_premise_value")
        if type(value) is str and (not 0 < len(value) <= MAX_PREMISE_VALUE_CHARS):
            raise ValueError("invalid_premise_value")
        if type(value) is int and not -(2**31) <= value <= 2**31 - 1:
            raise ValueError("invalid_premise_value")
        return value

    @model_validator(mode="after")
    def numeric_domain_label(self):
        if self.field == "resource_numeric_domain" and (
            type(self.value) is not str
            or self.value not in ("unspecified", "sequence_number")
        ):
            raise ValueError("invalid_resource_numeric_domain")
        return self


class PolicyPremiseScenarioInput(DomainModel):
    context_digest: Digest | None
    native_outcome: NativeOutcome
    diagnostic: NativeDiagnostic
    premise_document_status: PremiseDocumentStatus
    premises: Annotated[
        tuple[PremiseValue, ...], Field(max_length=MAX_PREMISE_FIELDS)
    ] = ()
    native_evidence_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_NATIVE_EVIDENCE_IDS)
    ] = ()

    @model_validator(mode="after")
    def consistent(self):
        names = tuple(item.field for item in self.premises)
        if names != tuple(sorted(set(names))):
            raise ValueError("noncanonical_premises")
        if self.native_evidence_ids != tuple(sorted(set(self.native_evidence_ids))):
            raise ValueError("noncanonical_native_evidence")
        if (self.native_outcome == "blocked") != (self.diagnostic in _BLOCKED):
            raise ValueError("invalid_blocked_diagnostic")
        if (self.native_outcome == "context_required") != (
            self.diagnostic in _CONTEXT_REQUIRED
        ):
            raise ValueError("invalid_context_diagnostic")
        if (self.native_outcome == "inconclusive") != (
            self.diagnostic in _INCONCLUSIVE
        ):
            raise ValueError("invalid_inconclusive_diagnostic")
        if (
            self.native_outcome == "evidence_satisfied"
            and self.diagnostic not in _POSITIVE.values()
        ):
            raise ValueError("invalid_positive_diagnostic")
        if (
            self.native_outcome == "refuted"
            and self.diagnostic not in _NEGATIVE.values()
        ):
            raise ValueError("invalid_negative_diagnostic")
        if (self.native_outcome == "evidence_satisfied") != bool(
            self.native_evidence_ids
        ):
            raise ValueError("invalid_native_evidence_binding")
        if self.premise_document_status == "parsed":
            if (
                self.context_digest is None
                or not self.premises
                or self.native_outcome
                not in ("evidence_satisfied", "refuted", "inconclusive")
            ):
                raise ValueError("parsed_context_requires_premises")
        elif self.premises:
            raise ValueError("unparsed_context_has_premises")
        if self.premise_document_status == "not_provided":
            if self.context_digest is not None or not (
                (
                    self.native_outcome == "context_required"
                    and self.diagnostic == "context_missing"
                )
                or (
                    self.native_outcome == "inconclusive"
                    and self.diagnostic in _INCONCLUSIVE
                )
            ):
                raise ValueError("invalid_missing_context")
        elif self.premise_document_status == "unaccepted":
            if self.context_digest is None or self.native_outcome != "context_required":
                raise ValueError("invalid_unaccepted_context")
        elif self.premise_document_status == "blocked":
            if self.native_outcome != "blocked":
                raise ValueError("invalid_blocked_context")
        elif self.premise_document_status == "invalid":
            if self.context_digest is None or self.native_outcome != "inconclusive":
                raise ValueError("invalid_context_document")
        return self


class PolicyPremiseInput(DomainModel):
    schema_version: Literal["policy-premise-input.g3c.v1"] = (
        "policy-premise-input.g3c.v1"
    )
    rule_id: PolicyReadRule
    revision: Revision
    descriptor_digest: Digest
    requirements: Annotated[tuple[Requirement, ...], Field(min_length=1, max_length=32)]
    alternatives: Annotated[tuple[Alternative, ...], Field(min_length=1, max_length=16)]
    scenarios: Annotated[
        tuple[PolicyPremiseScenarioInput, ...],
        Field(min_length=1, max_length=MAX_SCENARIOS),
    ]

    @model_validator(mode="after")
    def consistent(self):
        if self.requirements != tuple(
            sorted(set(self.requirements))
        ) or self.alternatives != tuple(sorted(set(self.alternatives))):
            raise ValueError("noncanonical_rule_descriptor")
        keys = tuple(row.context_digest or "" for row in self.scenarios)
        if keys != tuple(sorted(set(keys))):
            raise ValueError("noncanonical_scenarios")
        expected = _field_vector(
            self.rule_id,
            (
                tuple(p.field for p in row.premises)
                for row in self.scenarios
                if row.premise_document_status == "parsed"
            ),
        )
        for row in self.scenarios:
            names = frozenset(item.field for item in row.premises)
            if row.premise_document_status == "parsed" and names != expected:
                raise ValueError("incomplete_premise_document")
            if row.premise_document_status == "parsed":
                values = {item.field: item.value for item in row.premises}
                if (
                    values.get("resource_numeric_domain") == "sequence_number"
                    and type(values.get("resource_id")) is not int
                ):
                    raise ValueError("invalid_resource_numeric_domain")
            if (
                row.native_outcome == "evidence_satisfied"
                and row.diagnostic != _POSITIVE[self.rule_id]
            ):
                raise ValueError("rule_positive_diagnostic_mismatch")
            if (
                row.native_outcome == "refuted"
                and row.diagnostic != _NEGATIVE[self.rule_id]
            ):
                raise ValueError("rule_negative_diagnostic_mismatch")
        return self


class PolicyPremiseScenarioSummary(DomainModel):
    context_digest: Digest | None
    native_outcome: NativeOutcome
    diagnostic: NativeDiagnostic
    premise_document_status: PremiseDocumentStatus
    premise_fields: Annotated[
        tuple[PremiseField, ...], Field(max_length=MAX_PREMISE_FIELDS)
    ]
    native_evidence_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_NATIVE_EVIDENCE_IDS)
    ] = ()
    conditional_alternative_candidate: Alternative | None = None
    alternative_basis: Literal["accepted_context_native_refutation"] | None = None

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.premise_fields != tuple(sorted(set(self.premise_fields)))
            or self.native_evidence_ids != tuple(sorted(set(self.native_evidence_ids)))
            or (self.native_outcome == "evidence_satisfied")
            != bool(self.native_evidence_ids)
            or (self.premise_document_status == "parsed") != bool(self.premise_fields)
        ):
            raise ValueError("invalid_scenario_summary")
        if (self.conditional_alternative_candidate is None) != (
            self.alternative_basis is None
        ):
            raise ValueError("invalid_conditional_alternative")
        if self.conditional_alternative_candidate is not None and (
            self.native_outcome != "refuted" or self.native_evidence_ids
        ):
            raise ValueError("alternative_not_conditional")
        return self


class SemanticContextGroup(DomainModel):
    group_id: Digest
    context_digests: Annotated[
        tuple[Digest, ...], Field(min_length=2, max_length=MAX_SCENARIOS)
    ]
    outcome_variation: bool

    @model_validator(mode="after")
    def canonical(self):
        if self.context_digests != tuple(sorted(set(self.context_digests))):
            raise ValueError("noncanonical_context_group")
        return self


class PremiseComparison(DomainModel):
    left_context_digest: Digest
    right_context_digest: Digest
    changed_fields: Annotated[
        tuple[PremiseField, ...], Field(max_length=MAX_PREMISE_FIELDS)
    ]
    unchanged_fields: Annotated[
        tuple[PremiseField, ...], Field(max_length=MAX_PREMISE_FIELDS)
    ]
    outcome_relation: OutcomeRelation
    interpretation: PremiseInterpretation
    causality_verified: Literal[False] = False

    @field_validator("causality_verified", mode="before")
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.left_context_digest >= self.right_context_digest
            or self.changed_fields != tuple(sorted(set(self.changed_fields)))
            or self.unchanged_fields != tuple(sorted(set(self.unchanged_fields)))
            or set(self.changed_fields) & set(self.unchanged_fields)
        ):
            raise ValueError("invalid_premise_comparison")
        return self


def _outcome_relation(left: NativeOutcome, right: NativeOutcome) -> OutcomeRelation:
    if left == right:
        return "same_outcome"
    if left == "evidence_satisfied" and right == "refuted":
        return "support_to_refutation"
    if left == "refuted" and right == "evidence_satisfied":
        return "refutation_to_support"
    if "blocked" in (left, right):
        return "blocked_vs_evaluated"
    if left == "evidence_satisfied" and right not in ("evidence_satisfied", "refuted"):
        return "support_to_unresolved"
    if left not in ("evidence_satisfied", "refuted") and right == "evidence_satisfied":
        return "unresolved_to_support"
    if left == "refuted" and right not in ("evidence_satisfied", "refuted"):
        return "refutation_to_unresolved"
    if left not in ("evidence_satisfied", "refuted") and right == "refuted":
        return "unresolved_to_refutation"
    return "unresolved_vs_unresolved"


def _interpretation(left, right, changed_fields, parsed):
    if (
        not parsed
        or left.native_outcome not in ("evidence_satisfied", "refuted")
        or right.native_outcome not in ("evidence_satisfied", "refuted")
    ):
        return "UNRESOLVED_COMPARISON"
    if left.native_outcome == right.native_outcome:
        return (
            "SEMANTICALLY_EQUIVALENT_CONTEXTS"
            if not changed_fields
            else "PREMISE_CHANGE_WITH_STABLE_OUTCOME"
        )
    if not changed_fields:
        return "OUTCOME_VARIATION_WITHOUT_PREMISE_CHANGE"
    if len(changed_fields) == 1:
        return "SINGLE_PREMISE_CHANGE_ASSOCIATED_WITH_OUTCOME_CHANGE"
    return "MULTIPLE_PREMISE_CHANGES_ASSOCIATED_WITH_OUTCOME_CHANGE"


def _conclusion(outcomes):
    states = set(outcomes)
    if states == {"blocked"}:
        return "BLOCKED"
    if {"evidence_satisfied", "refuted"} <= states:
        return "CONTEXT_DEPENDENT"
    if states == {"evidence_satisfied"}:
        return "CONDITIONAL_SUPPORT"
    if states == {"refuted"}:
        return "CONDITIONAL_REFUTATION"
    return "UNRESOLVED"


class PolicyPremiseReport(DomainModel):
    schema_version: Literal["policy-premise-report.g3c.v1"] = (
        "policy-premise-report.g3c.v1"
    )
    rule_id: PolicyReadRule
    revision: Revision
    descriptor_digest: Digest
    requirements: Annotated[tuple[Requirement, ...], Field(max_length=32)]
    alternatives: Annotated[tuple[Alternative, ...], Field(max_length=16)]
    scenarios: Annotated[
        tuple[PolicyPremiseScenarioSummary, ...],
        Field(min_length=1, max_length=MAX_SCENARIOS),
    ]
    comparisons: Annotated[
        tuple[PremiseComparison, ...], Field(max_length=MAX_COMPARISONS)
    ]
    equivalent_context_groups: Annotated[
        tuple[SemanticContextGroup, ...], Field(max_length=MAX_SCENARIOS)
    ]
    conclusion: ReasoningConclusion
    incomplete: bool
    policy_truth_verified: Literal[False] = False
    semantic_causation_verified: Literal[False] = False
    semantic_contradiction_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "policy_truth_verified",
        "semantic_causation_verified",
        "semantic_contradiction_verified",
        "authorization_verified",
        "finding_created",
        "dispatch_enabled",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def canonical_output(self):
        keys = tuple(row.context_digest or "" for row in self.scenarios)
        if keys != tuple(sorted(set(keys))):
            raise ValueError("noncanonical_scenarios")
        digests = tuple(
            row.context_digest
            for row in self.scenarios
            if row.context_digest is not None
        )
        pairs = tuple(
            (row.left_context_digest, row.right_context_digest)
            for row in self.comparisons
        )
        expected_pairs = tuple(
            (left, right)
            for i, left in enumerate(sorted(digests))
            for right in sorted(digests)[i + 1 :]
        )
        if pairs != tuple(sorted(set(pairs))) or pairs != expected_pairs:
            raise ValueError("noncanonical_comparisons")
        group_ids = tuple(row.group_id for row in self.equivalent_context_groups)
        if group_ids != tuple(sorted(set(group_ids))):
            raise ValueError("noncanonical_groups")
        if self.requirements != tuple(
            sorted(set(self.requirements))
        ) or self.alternatives != tuple(sorted(set(self.alternatives))):
            raise ValueError("noncanonical_rule_descriptor")
        by_digest = {
            row.context_digest: row
            for row in self.scenarios
            if row.context_digest is not None
        }
        grouped = set()
        for group in self.equivalent_context_groups:
            if not set(group.context_digests) <= by_digest.keys() or grouped & set(
                group.context_digests
            ):
                raise ValueError("invalid_semantic_context_group")
            grouped.update(group.context_digests)
            outcomes = {by_digest[d].native_outcome for d in group.context_digests}
            if group.outcome_variation != (
                len(outcomes) > 1
            ) or group.group_id != identity(
                "policy-premise-semantic-group.g3c.v1",
                self.rule_id,
                *group.context_digests,
            ):
                raise ValueError("invalid_semantic_context_variation")
        parsed_fields = _field_vector(
            self.rule_id,
            (
                row.premise_fields
                for row in self.scenarios
                if row.premise_document_status == "parsed"
            ),
        )
        for row in self.scenarios:
            expected_fields = (
                parsed_fields
                if row.premise_document_status == "parsed"
                else frozenset()
            )
            if set(row.premise_fields) != expected_fields:
                raise ValueError("invalid_scenario_premise_fields")
            if (row.native_outcome == "blocked") != (row.diagnostic in _BLOCKED):
                raise ValueError("invalid_summary_blocked_diagnostic")
            if (row.native_outcome == "context_required") != (
                row.diagnostic in _CONTEXT_REQUIRED
            ):
                raise ValueError("invalid_summary_context_diagnostic")
            if (row.native_outcome == "inconclusive") != (
                row.diagnostic in _INCONCLUSIVE
            ):
                raise ValueError("invalid_summary_inconclusive_diagnostic")
            if (
                row.native_outcome == "evidence_satisfied"
                and row.diagnostic != _POSITIVE[self.rule_id]
            ):
                raise ValueError("invalid_summary_positive_diagnostic")
            if (
                row.native_outcome == "refuted"
                and row.diagnostic != _NEGATIVE[self.rule_id]
            ):
                raise ValueError("invalid_summary_negative_diagnostic")
            if row.premise_document_status == "parsed":
                if row.context_digest is None or row.native_outcome not in (
                    "evidence_satisfied",
                    "refuted",
                    "inconclusive",
                ):
                    raise ValueError("invalid_summary_parsed_context")
            elif row.premise_document_status == "not_provided":
                if row.context_digest is not None or not (
                    (
                        row.native_outcome == "context_required"
                        and row.diagnostic == "context_missing"
                    )
                    or (
                        row.native_outcome == "inconclusive"
                        and row.diagnostic in _INCONCLUSIVE
                    )
                ):
                    raise ValueError("invalid_summary_missing_context")
            elif row.premise_document_status == "unaccepted":
                if (
                    row.context_digest is None
                    or row.native_outcome != "context_required"
                ):
                    raise ValueError("invalid_summary_unaccepted_context")
            elif row.premise_document_status == "blocked":
                if row.native_outcome != "blocked":
                    raise ValueError("invalid_summary_blocked_context")
            elif row.premise_document_status == "invalid":
                if row.context_digest is None or row.native_outcome != "inconclusive":
                    raise ValueError("invalid_summary_context_document")
            alternative = None
            if row.native_outcome == "refuted":
                if row.diagnostic == "owner_authorized" and self.rule_id in (
                    "I01.owner-only-read.v1",
                    "D01.restricted-credential-read.v1",
                ):
                    alternative = "authorized_owner"
                elif row.diagnostic == "role_authorized" and self.rule_id in (
                    "I02.privileged-read.v1",
                    "I03.protected-field-read.v1",
                ):
                    alternative = "authorized_role"
            if row.conditional_alternative_candidate != alternative:
                raise ValueError("invalid_conditional_alternative_mapping")
            if alternative is not None and alternative not in self.alternatives:
                raise ValueError("undeclared_conditional_alternative")
        for row in self.comparisons:
            left, right = (
                by_digest[row.left_context_digest],
                by_digest[row.right_context_digest],
            )
            parsed = (
                left.premise_document_status
                == right.premise_document_status
                == "parsed"
            )
            if parsed:
                if set(row.changed_fields) | set(row.unchanged_fields) != parsed_fields:
                    raise ValueError("incomplete_comparison_fields")
            elif row.changed_fields or row.unchanged_fields:
                raise ValueError("unresolved_comparison_has_fields")
            expected_relation = _outcome_relation(
                left.native_outcome, right.native_outcome
            )
            if row.outcome_relation != expected_relation:
                raise ValueError("invalid_outcome_relation")
            expected_interpretation = _interpretation(
                left, right, row.changed_fields, parsed
            )
            if row.interpretation != expected_interpretation:
                raise ValueError("invalid_premise_interpretation")
        expected_conclusion = _conclusion(row.native_outcome for row in self.scenarios)
        expected_incomplete = any(
            row.premise_document_status != "parsed"
            or row.native_outcome not in ("evidence_satisfied", "refuted")
            for row in self.scenarios
        )
        if (
            self.conclusion != expected_conclusion
            or self.incomplete != expected_incomplete
        ):
            raise ValueError("invalid_premise_summary")
        return self
