"""Bounded offline evaluation of typed business invariants in one Foundation run."""

from collections import Counter
from typing import Annotated, Literal

from pydantic import Field, model_validator

from srf.core.models import Digest, identity

from . import _invariant_profiles as profiles_api
from . import _invariant_rules as rules
from ._foundation_config import FoundationError, validated_options
from ._invariant_profiles import (
    AllowedTransition,
    ForbiddenTransition,
    InvariantProfile,
    MonotonicConstraint,
    RequiredRelationship,
)
from .analysis_foundation import (
    Code,
    FoundationManifest,
    FoundationOptions,
    FoundationSummary,
    Limit,
    OperandEvidence,
    PrivacyPolicyV1,
    SafeModel,
    WorkflowCorrelationProfile,
    _own_run,
)
from .source_coverage import CoverageBatchV1

Verdict = Literal[
    "candidate", "consistent_with_observations", "indeterminate", "not_applicable"
]

RuleTag = Literal[
    "allowed_transition",
    "forbidden_transition",
    "monotonic_constraint",
    "required_relationship",
]
Reason = Literal[
    "unknown_operation",
    "different_operation",
    "different_collection",
    "unknown_immediacy",
    "missing_operand",
    "intermediate_observed",
    "unknown_exception",
    "exception_applies",
    "unknown_projection",
    "different_projection",
    "observed_deviation",
    "observed_consistency",
    "unknown_order",
    "ambiguous_order",
    "different_epoch",
    "unknown_enum_order",
    "candidates_limit",
    "invalid_config_or_dependency",
]
Role = Literal[
    "resource",
    "tenant",
    "before",
    "after",
    "intermediate",
    "exception",
    "left",
    "right",
    "projection",
    "value_earlier",
    "order_earlier",
    "epoch_earlier",
    "resource_earlier",
    "tenant_earlier",
    "projection_earlier",
    "value_later",
    "order_later",
    "epoch_later",
    "resource_later",
    "tenant_later",
    "projection_later",
    "epoch_left",
    "epoch_right",
    "resource_left",
    "resource_right",
    "tenant_left",
    "tenant_right",
    "projection_left",
    "projection_right",
]
StageLimit = Literal["evaluations", "candidates"]

__all__ = [
    "AllowedTransition",
    "ForbiddenTransition",
    "InvariantProfile",
    "MonotonicConstraint",
    "RequiredRelationship",
    "InvariantLimits",
    "CandidateEvidence",
    "CandidateDiagnostic",
    "RuleEvaluation",
    "StatefulSecurityCandidate",
    "StatefulSecurityAnalysis",
    "AnalysisSummary",
    "analyze_business_invariants",
]


class InvariantLimits(SafeModel):
    max_profiles: Annotated[int, Field(ge=1, le=4)] = 1
    max_rules_per_profile: Annotated[int, Field(ge=1, le=64)] = 16
    max_evaluations: Annotated[int, Field(ge=0, le=100000)] = 16000
    max_candidates: Annotated[int, Field(ge=0, le=2048)] = 256


class CandidateEvidence(SafeModel):
    role: Role
    id: Digest
    operand: OperandEvidence
    selector: str
    upstream_observation_id: Digest | None = None
    operation_request_message_id: Digest
    operation_intent_id: Digest
    collection_resource_ref: int
    upstream_resource_id: Digest
    resource_group_id: Digest | None = None
    origin_scope_id: Digest
    tenant_scope_id: Digest | None = None


class StatefulSecurityCandidate(SafeModel):
    id: Digest
    kind: Literal["invariant"] = "invariant"
    confidence: Literal["limited"] = "limited"
    semantic_profile_id: Digest
    profile_id: int
    profile_version: int
    rule_id: int
    rule_version: int
    rule_tag: RuleTag
    basis: Literal["same_response_record", "declared_sequence_order"]
    tenant_independent: bool
    confidence_basis: Literal["single_observed_chain"] = "single_observed_chain"
    temporal_uncertainty: Literal["backend_unknown"] = "backend_unknown"
    counterevidence_status: Literal["unknown"] = "unknown"
    limitation_codes: tuple[
        Literal[
            "observed_only",
            "method_intent_only",
            "profile_semantics",
            "counterevidence_not_exhaustive",
        ],
        ...,
    ] = (
        "observed_only",
        "method_intent_only",
        "profile_semantics",
        "counterevidence_not_exhaustive",
    )
    supporting: Annotated[
        tuple[CandidateEvidence, ...], Field(min_length=1, max_length=16)
    ]
    contradicting: tuple[CandidateEvidence, ...] = ()

    @model_validator(mode="after")
    def unique_evidence(self):
        if len({e.role for e in self.supporting}) != len(self.supporting):
            raise ValueError("invalid_evidence")
        return self


class CandidateDiagnostic(SafeModel):
    code: Code | Reason
    rule_id: int | None = None


class RuleEvaluation(SafeModel):
    profile_ref: int
    rule_id: int
    rule_version: int
    rule_tag: RuleTag
    operation_intent_id: Digest | None = None
    operation_request_message_id: Digest | None = None
    resource_id: Digest | None = None
    supporting: Annotated[tuple[CandidateEvidence, ...], Field(max_length=16)] = ()
    outcome: Verdict
    reason: Code | Reason
    candidate_id: Digest | None = None
    occurrence_id: Digest
    other_occurrence_id: Digest | None = None

    @model_validator(mode="after")
    def candidate_binding(self):
        if (self.outcome == "candidate") != (self.candidate_id is not None):
            raise ValueError("invalid_evaluation")
        if self.outcome == "consistent_with_observations" and not self.supporting:
            raise ValueError("invalid_evaluation")
        if self.outcome in ("candidate", "indeterminate") and self.supporting:
            raise ValueError("invalid_evaluation")
        return self


class ProfileReference(SafeModel):
    profile_id: int
    version: int
    semantic_id: Digest


class StageBReservation(SafeModel):
    work_bytes: int
    exchange_visits: int
    output_slots: int


class AnalysisSummary(SafeModel):
    evaluations: int = 0
    candidates: int = 0
    indeterminate: int = 0
    consistent: int = 0
    not_applicable: int = 0
    comparisons: int = 0
    evidence_references: int = 0
    suppressed_candidates: int = 0
    suppressed_evaluations: int = 0
    suppressed_diagnostics: int = 0
    skipped_rules: int = 0
    evaluation_truncated: bool = False
    exhausted: tuple[Limit | StageLimit, ...] = ()


class StatefulSecurityAnalysis(SafeModel):
    status: Literal["complete", "partial", "failed"]
    ruleset: Literal["business-invariants.v1"] = "business-invariants.v1"
    source_receipt_id: Digest | None = None
    manifest: FoundationManifest | None = None
    coverage: CoverageBatchV1 | None = None
    foundation_summary: FoundationSummary | None = None
    limits: InvariantLimits | None = None
    stage_b_reservation: StageBReservation | None = None
    profiles: tuple[ProfileReference, ...] = ()
    evaluations: tuple[RuleEvaluation, ...] = ()
    candidates: tuple[StatefulSecurityCandidate, ...] = ()
    diagnostics: tuple[CandidateDiagnostic, ...] = ()
    summary: AnalysisSummary = Field(default_factory=AnalysisSummary)


def _evidence(run, role, operand):
    binding = operand.binding
    loc = binding.locator
    ref = identity(
        "invariant-evidence-v1",
        role,
        binding.blob_id,
        loc.occurrence_id,
        loc.message_id,
        loc.direction,
        loc.slot,
        loc.kind,
        loc.ordinal,
        binding.mapping_ref,
    )
    event = run.events[loc.occurrence_id][1]
    resource = run.resources[loc.occurrence_id]
    req = run.slot_keys[operand.request_slot]
    mapping = run.policy.mappings[req.mapping_ref]
    if operand.observation_ref is not None:
        _, field = run._observation(req, mapping)
        observation_id = field.id
    elif operand.tenant_observation_ref is not None:
        observation_id = run.bundle.workflow.tenant_observations[
            operand.tenant_observation_ref
        ].id
    else:
        observation_id = resource[1].id
    # Public selectors identify the normalized representation/ordinal, not
    # the private field value or arbitrary header name.
    base = f"/log/entries/{event.position}/{loc.direction}"
    selector = (
        base
        + {
            "request_header": f"/headers/{loc.ordinal}",
            "request_form_param": f"/postData/params/{loc.ordinal}",
            "request_json_member": f"/postData/text@member/{loc.ordinal}",
            "response_json_member": f"/content/text@member/{loc.ordinal}",
        }[loc.kind]
    )
    return CandidateEvidence(
        role=role,
        id=ref,
        operand=operand,
        selector=selector,
        upstream_observation_id=observation_id,
        operation_request_message_id=event.request_message_id,
        operation_intent_id=event.intent_id,
        collection_resource_ref=resource[0],
        upstream_resource_id=resource[1].id,
        resource_group_id=resource[1].group_id,
        origin_scope_id=event.origin_scope_id,
        tenant_scope_id=event.tenant_scope_id,
    )


def _collect(run, profiles, semantic_ids, limits):
    evaluations = []
    candidates = []
    diagnostics = []
    suppressed = 0
    suppressed_candidates = 0
    suppressed_evaluations = 0
    operands = {o.request_slot: o.evidence for o in run.outcomes if o.evidence}
    evidence_count = len(operands)
    exhausted = set(run.exhausted)
    status = run.status
    total_rules = sum(len(p.rules) for p in profiles)
    finished_rules = 0
    stop = False
    index = None
    stage_reservation = None
    if run.bundle is not None and run.manifest is not None and run.status != "failed":
        reservation = run.manifest.reservation
        # Stage B uses the same comparison/evidence/diagnostic sinks. Reserve
        # its separate bounded evaluation and candidate records before work.
        planning_units = sum(
            6 if isinstance(rule, MonotonicConstraint) else 2
            for profile in profiles
            for rule in profile.rules
        )
        planned_visits = planning_units * len(run.events)
        extra_outputs = limits.max_evaluations + limits.max_candidates + len(profiles)
        extra_bytes = 128 * (extra_outputs + len(run.requests) + planned_visits)
        stage_reservation = StageBReservation(
            work_bytes=extra_bytes,
            exchange_visits=planned_visits + len(run.events),
            output_slots=extra_outputs,
        )
        if (
            reservation.output_slots + extra_outputs
            > run.options.aggregate.max_output_slots
            or reservation.work_bytes + extra_bytes
            > run.options.aggregate.max_work_bytes
            or reservation.exchange_visits + stage_reservation.exchange_visits
            > run.options.aggregate.max_exchange_visits
        ):
            exhausted.add("aggregate")
            status = "partial"
            run.issue("aggregate_limit")
        elif limits.max_evaluations == 0 and total_rules and run.events:
            exhausted.add("evaluations")
            status = "partial"
        else:
            index = rules.build_index(run)
    for p, profile in enumerate(profiles):
        if index is None or stop:
            break
        for rule in sorted(profile.rules, key=lambda r: r.rule_id):
            items = iter(rules.work_items(run, rule, index))
            emitted_for_rule = 0
            while True:
                # A work item can plan and sort a group before yielding.
                # Never advance it after the evaluation budget is spent.
                if emitted_for_rule >= len(run.events):
                    break
                if len(evaluations) >= limits.max_evaluations:
                    exhausted.add("evaluations")
                    status = "partial"
                    stop = True
                    break
                try:
                    item = next(items)
                except StopIteration:
                    break
                emitted_for_rule += 1
                outcome, reason, roles = rules.evaluate(run, rule, item, index)
                candidate_id = None
                supporting = ()
                cap = None
                if (
                    outcome in ("candidate", "consistent_with_observations")
                    and not roles
                ):
                    raise FoundationError("dependency_mismatch")
                if outcome == "candidate" and len(candidates) >= limits.max_candidates:
                    cap = "candidates"
                elif len(roles) > run.options.max_evidence - evidence_count:
                    cap = "evidence"
                if cap:
                    exhausted.add(cap)
                    status = "partial"
                    if outcome == "candidate":
                        suppressed_candidates += 1
                    else:
                        suppressed_evaluations += 1
                    outcome, reason = "indeterminate", cap + "_limit"
                elif roles:
                    supporting = tuple(
                        _evidence(run, role, operands[slot]) for role, slot in roles
                    )
                    evidence_count += len(supporting)
                if outcome == "candidate":
                    candidate_id = identity(
                        "stateful-security-candidate-v1",
                        semantic_ids[p],
                        rule.rule_id,
                        rule.version,
                        "invariant",
                        *(e.id for e in supporting),
                    )
                    candidates.append(
                        StatefulSecurityCandidate(
                            id=candidate_id,
                            semantic_profile_id=semantic_ids[p],
                            profile_id=profile.profile_id,
                            profile_version=profile.version,
                            rule_id=rule.rule_id,
                            rule_version=rule.version,
                            rule_tag=rule.tag,
                            basis=(
                                "declared_sequence_order"
                                if isinstance(rule, MonotonicConstraint)
                                else "same_response_record"
                            ),
                            tenant_independent=rule.tenant_independent,
                            supporting=supporting,
                        )
                    )
                    supporting = ()
                event = run.events[item[0]][1]
                resource = run.resources.get(item[0])
                evaluations.append(
                    RuleEvaluation(
                        profile_ref=p,
                        rule_id=rule.rule_id,
                        rule_version=rule.version,
                        rule_tag=rule.tag,
                        operation_intent_id=event.intent_id
                        if item[0] in index[1]
                        else None,
                        operation_request_message_id=event.request_message_id
                        if item[0] in index[1]
                        else None,
                        resource_id=resource[1].id if resource is not None else None,
                        supporting=supporting,
                        outcome=outcome,
                        reason=reason,
                        candidate_id=candidate_id,
                        occurrence_id=item[0],
                        other_occurrence_id=item[1],
                    )
                )
                if outcome == "indeterminate":
                    status = "partial"
                    if (
                        len(diagnostics) + len(run.diagnostics)
                        < run.options.max_diagnostics
                    ):
                        diagnostics.append(
                            CandidateDiagnostic(rule_id=rule.rule_id, code=reason)
                        )
                        run.diag_limit -= 1
                    else:
                        suppressed += 1
                        exhausted.add("diagnostics")
                        status = "partial"
                if "comparisons" in run.exhausted:
                    stop = True
                    break
            if stop:
                break
            finished_rules += 1
    foundation = run.analysis()
    exhausted.update(foundation.summary.exhausted)
    outcomes = Counter(e.outcome for e in evaluations)
    return StatefulSecurityAnalysis(
        status="partial"
        if status == "complete" and run.status == "partial"
        else status,
        source_receipt_id=run.manifest.source_receipt_id if run.manifest else None,
        manifest=run.manifest,
        coverage=run.coverage,
        foundation_summary=foundation.summary,
        limits=limits,
        stage_b_reservation=stage_reservation,
        profiles=tuple(
            ProfileReference(
                profile_id=p.profile_id, version=p.version, semantic_id=digest
            )
            for p, digest in zip(profiles, semantic_ids, strict=True)
        ),
        evaluations=tuple(evaluations),
        candidates=tuple(candidates),
        diagnostics=tuple(CandidateDiagnostic(code=d.code) for d in run.diagnostics)
        + tuple(diagnostics),
        summary=AnalysisSummary(
            evaluations=len(evaluations),
            candidates=len(candidates),
            consistent=outcomes["consistent_with_observations"],
            indeterminate=outcomes["indeterminate"],
            not_applicable=outcomes["not_applicable"],
            comparisons=run.comparisons,
            evidence_references=evidence_count,
            suppressed_candidates=suppressed_candidates,
            suppressed_evaluations=suppressed_evaluations,
            suppressed_diagnostics=suppressed + run.suppressed_diagnostics,
            skipped_rules=total_rules - finished_rules,
            evaluation_truncated=stop or (index is None and total_rules > 0),
            exhausted=tuple(sorted(exhausted)),
        ),
    )


def analyze_business_invariants(
    import_result,
    requests=(),
    *,
    profiles,
    options=None,
    profile=None,
    policy=None,
    limits=None,
):
    """Validate profiles before opening one trusted run and release it on every exit."""
    diag_limit = 64
    try:
        options = validated_options(FoundationOptions() if options is None else options)
        diag_limit = options.max_diagnostics
        limits = InvariantLimits() if limits is None else limits
        if type(limits) is not InvariantLimits:
            raise ValueError("invalid_config")
        limits = InvariantLimits(**dict(limits))
        if type(profiles) is not tuple or not 1 <= len(profiles) <= limits.max_profiles:
            raise ValueError("invalid_profile")
        if any(
            type(p) is not InvariantProfile
            or type(p.rules) is not tuple
            or len(p.rules) > limits.max_rules_per_profile
            for p in profiles
        ):
            raise ValueError("invalid_profile")
        policy = PrivacyPolicyV1() if policy is None else policy
        profile = WorkflowCorrelationProfile() if profile is None else profile
        prepared = tuple(
            profiles_api._prepare_snapshot(
                p, profile, policy, max_profile_bytes=options.max_config_bytes
            )
            for p in profiles
        )
        profiles, workflows, policies, semantic_ids = zip(
            *sorted(prepared, key=lambda p: p[0].profile_id), strict=True
        )
        expected_workflow, expected_policy = workflows[0], policies[0]
        if any(
            w != expected_workflow or p != expected_policy
            for w, p in zip(workflows, policies, strict=True)
        ):
            raise FoundationError("dependency_mismatch")
        if len({p.profile_id for p in profiles}) != len(profiles):
            raise ValueError("duplicate_profile")
        with _own_run(
            import_result,
            requests,
            options=options,
            profile=expected_workflow,
            policy=expected_policy,
        ) as run:
            if run.bundle is not None and run.manifest is not None:
                if (
                    run.bundle.config.profile != expected_workflow
                    or run.bundle.config.policy != expected_policy
                    or run.bundle.config.options != options
                ):
                    raise FoundationError("dependency_mismatch")
            return _collect(run, profiles, semantic_ids, limits)
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        RecursionError,
        OverflowError,
    ):
        return StatefulSecurityAnalysis(
            status="failed",
            diagnostics=(CandidateDiagnostic(code="invalid_config_or_dependency"),)
            if diag_limit
            else (),
            summary=AnalysisSummary(
                suppressed_diagnostics=int(not diag_limit),
                exhausted=() if diag_limit else ("diagnostics",),
            ),
        )
