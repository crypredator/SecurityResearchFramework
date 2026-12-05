"""Offline Stage C evaluator. No source operands cross the owning run boundary."""

from collections import Counter
from typing import Literal

from pydantic import Field, model_validator

from srf.core.models import Digest, identity
from srf.integrations.http.models import ImportResult

from . import _idempotency_attempts as attempts
from . import _idempotency_effects as effects
from ._foundation_config import (
    FoundationError,
    reserve_work,
    snapshot,
    validated_options,
)
from ._idempotency_profiles import (
    TTL,
    IdempotencyLimits,
    IdempotencyProfile,
    Milliseconds,
    prepare_profile,
)
from ._invariant_rules import build_index
from .analysis_foundation import (
    Code,
    FoundationManifest,
    FoundationOptions,
    FoundationSummary,
    Limit,
    OperandEvidence,
    SafeModel,
    _own_run,
)
from .business_invariants import ProfileReference, StageBReservation, Verdict
from .source_coverage import CoverageBatchV1

Reason = Literal[
    "invalid_config_or_dependency",
    "incomplete_observation_set",
    "unknown_operation",
    "different_method",
    "unknown_route",
    "different_route",
    "key_unavailable",
    "missing_operand",
    "request_effect_link_unknown",
    "authority_unknown",
    "unknown_window",
    "outside_window",
    "different_key",
    "different_request_semantics",
    "attempt_not_distinct",
    "unknown_clock",
    "different_window",
    "compatible_retry",
    "compatible_attempt",
    "unknown_attempt",
    "nonfinal_response",
    "nonfinal_effect",
    "missing_final_evidence",
    "canonical_identity_unknown",
    "reversal_observed",
    "reversal_unknown",
    "window_count_conflict",
    "same_canonical_effect",
    "additional_effect_identity_unknown",
    "different_final_effects",
    "group_members_limit",
    "groups_limit",
    "evaluation_limit",
    "missing_retry",
    "group_final_evidence_unknown",
    "compatible_window_group",
    "candidates_limit",
    "group_membership_unknown",
]
Role = Literal[
    "resource",
    "tenant",
    "key",
    "retry_field",
    "attempt",
    "attempt_echo",
    "window",
    "window_start",
    "admission",
    "clock",
    "authority",
    "effect",
    "terminal_status",
    "canonical",
    "reversal",
    "effect_count",
    "window_complete",
]
StageLimit = Literal["evaluations", "groups", "group_members", "candidates"]

__all__ = [
    "IdempotencyProfile",
    "IdempotencyLimits",
    "IdempotencyAnalysis",
    "IdempotencyCandidate",
    "IdempotencyEvaluation",
    "IdempotencyEvidence",
    "IdempotencySummary",
    "WindowProof",
    "analyze_idempotency",
]


class IdempotencyEvidence(SafeModel):
    id: Digest
    role: Role
    operand: OperandEvidence
    selector: str
    upstream_observation_id: Digest | None = None
    operation_intent_id: Digest
    operation_request_message_id: Digest
    upstream_resource_id: Digest
    resource_group_id: Digest
    origin_scope_id: Digest
    tenant_scope_id: Digest


class AttemptProof(SafeModel):
    occurrence_id: Digest
    request_message_id: Digest
    response_message_id: Digest
    method_selector: str
    route_selector: str
    status_selector: str
    evidence: tuple[IdempotencyEvidence, ...]


class WindowProof(SafeModel):
    id: Digest
    profile_ref: int
    # A proof of all classified observed group members, not completeness of
    # the backend or capture. The actual values are never serialized.
    members: tuple[AttemptProof, ...]
    ttl_ms: TTL
    start_uncertainty_ms: Milliseconds
    admission_uncertainty_ms: Milliseconds
    basis: Literal["declared_authoritative_relative_window"] = (
        "declared_authoritative_relative_window"
    )


class IdempotencyCandidate(SafeModel):
    id: Digest
    kind: Literal["idempotency"] = "idempotency"
    semantic_profile_id: Digest
    profile_id: int
    profile_version: int
    rule_id: int
    rule_version: int
    confidence: Literal["limited"] = "limited"
    basis: Literal["distinct_canonical_final_effects"] = (
        "distinct_canonical_final_effects"
    )
    window_proof_id: Digest
    supporting: tuple[Digest, ...]
    contradicting: tuple[Digest, ...] = ()
    counterevidence_status: Literal["unknown"] = "unknown"
    limitation_codes: tuple[
        Literal[
            "observed_only",
            "profile_semantics",
            "counterevidence_not_exhaustive",
            "backend_unknown",
        ],
        ...,
    ] = (
        "observed_only",
        "profile_semantics",
        "counterevidence_not_exhaustive",
        "backend_unknown",
    )


class IdempotencyEvaluation(SafeModel):
    profile_ref: int
    occurrence_id: Digest | None = None
    other_occurrence_id: Digest | None = None
    outcome: Verdict
    reason: Code | Reason
    window_proof_id: Digest | None = None
    supporting: tuple[Digest, ...] = ()
    candidate_id: Digest | None = None
    local_evidence: tuple[IdempotencyEvidence, ...] = ()
    operation_request_message_id: Digest | None = None
    operation_selector: str | None = None

    @model_validator(mode="after")
    def proof_binding(self):
        if (self.outcome == "candidate") != (self.candidate_id is not None):
            raise ValueError("invalid_evaluation")
        if (
            self.outcome in ("candidate", "consistent_with_observations")
            and self.window_proof_id is None
        ):
            raise ValueError("invalid_evaluation")
        if self.outcome == "consistent_with_observations" and not self.supporting:
            raise ValueError("invalid_evaluation")
        if self.outcome == "not_applicable" and not (
            self.local_evidence or self.operation_request_message_id
        ):
            raise ValueError("invalid_evaluation")
        return self


class IdempotencyDiagnostic(SafeModel):
    code: Code | Reason
    profile_ref: int | None = None


class IdempotencySummary(SafeModel):
    evaluations: int = 0
    candidates: int = 0
    consistent: int = 0
    indeterminate: int = 0
    not_applicable: int = 0
    comparisons: int = 0
    evidence_references: int = 0
    groups: int = 0
    skipped_profiles: int = 0
    suppressed_candidates: int = 0
    suppressed_evaluations: int = 0
    suppressed_diagnostics: int = 0
    evaluation_truncated: bool = False
    exhausted: tuple[Limit | StageLimit, ...] = ()


class IdempotencyAnalysis(SafeModel):
    status: Literal["complete", "partial", "failed"]
    ruleset: Literal["idempotency.v1"] = "idempotency.v1"
    manifest: FoundationManifest | None = None
    coverage: CoverageBatchV1 | None = None
    foundation_summary: FoundationSummary | None = None
    limits: IdempotencyLimits | None = None
    reservation: StageBReservation | None = None
    profiles: tuple[ProfileReference, ...] = ()
    window_proofs: tuple[WindowProof, ...] = ()
    evaluations: tuple[IdempotencyEvaluation, ...] = ()
    candidates: tuple[IdempotencyCandidate, ...] = ()
    diagnostics: tuple[IdempotencyDiagnostic, ...] = ()
    summary: IdempotencySummary = Field(default_factory=IdempotencySummary)


def _reserve(source, requests, options, workflow, policy, limits, nprofiles):
    # Before Foundation dispatch, use exactly its declared reservation math.
    # This is a conservative operation allowance, not a CPU/RSS bound.
    if type(source) is not ImportResult or type(source.exchanges) is not tuple:
        raise FoundationError("invalid_input")
    n = len(source.exchanges)
    if n > options.max_input_exchanges:
        raise FoundationError("input_limit")
    if type(requests) not in (tuple, list):
        raise FoundationError("invalid_config")
    if len(requests) > min(options.max_requests, options.coverage.max_requests):
        raise FoundationError("request_limit")
    cfg = snapshot(options, workflow, policy, source.run.options)
    base = reserve_work(source, cfg, len(requests))
    visits = n * (1 + 12 * nprofiles)
    outputs = (
        limits.max_evaluations
        + limits.max_candidates
        + limits.max_groups
        + n * nprofiles
        + nprofiles
    )
    work = 128 * (outputs + len(requests) + visits)
    extra = StageBReservation(
        work_bytes=work, exchange_visits=visits, output_slots=outputs
    )
    for field in ("work_bytes", "exchange_visits", "output_slots"):
        if getattr(base, field) + getattr(extra, field) > getattr(
            options.aggregate, "max_" + field
        ):
            raise FoundationError("aggregate_limit")
    return extra, base


def _membership_complete(run):
    if (
        run.manifest.import_status != "complete"
        or run.manifest.coverage_status != "complete"
        or run.manifest.sensitive_status != "complete"
        or run.exhausted
        or run.meter.exhausted
        or len(run.events) != len(run.source.exchanges)
        or any(row.occurrence_id not in run.events for row in run.source.exchanges)
    ):
        return False
    # Native unknown_interval does not affect a profile's independent
    # authoritative relative-clock semantics. Reject all other partial
    # dependency causes, including diagnostic loss or skipped records.
    b, w = run.bundle.business, run.bundle.workflow
    if b.status == "partial" and (
        not b.diagnostics
        or any(d.code != "unknown_interval" for d in b.diagnostics)
        or b.summary.diagnostic_count != len(b.diagnostics)
    ):
        return False
    if w.status == "partial" and (
        not w.diagnostics
        or any(d.code != "stateful_analysis_partial" for d in w.diagnostics)
        or b.status != "partial"
        or w.summary.diagnostic_count != len(w.diagnostics)
    ):
        return False
    if any(
        (
            b.summary.skipped_exchanges,
            b.summary.skipped_fields,
            b.summary.skipped_comparisons,
            w.summary.skipped_exchanges,
            w.summary.skipped_observations,
            w.summary.skipped_mappings,
            w.summary.skipped_groups,
            w.summary.skipped_links,
            w.summary.skipped_workflows,
        )
    ):
        return False
    return True


def _evidence(run, role, operand):
    loc = operand.binding.locator
    ref = identity(
        "idempotency-evidence-v1",
        role,
        operand.binding.blob_id,
        loc.occurrence_id,
        loc.message_id,
        loc.direction,
        loc.slot,
        loc.kind,
        loc.ordinal,
        operand.binding.mapping_ref,
    )
    event = run.events[loc.occurrence_id][1]
    resource = run.resources[loc.occurrence_id][1]
    req = run.slot_keys[operand.request_slot]
    if operand.observation_ref is not None:
        _, field = run._observation(req, run.policy.mappings[req.mapping_ref])
        observation = field.id
    elif operand.tenant_observation_ref is not None:
        observation = run.bundle.workflow.tenant_observations[
            operand.tenant_observation_ref
        ].id
    elif operand.resource_ref is not None:
        observation = resource.id
    else:
        observation = None
    selector = (
        f"/log/entries/{event.position}/{loc.direction}"
        + {
            "request_header": f"/headers/{loc.ordinal}",
            "request_form_param": f"/postData/params/{loc.ordinal}",
            "request_json_member": f"/postData/text@member/{loc.ordinal}",
            "response_json_member": f"/content/text@member/{loc.ordinal}",
        }[loc.kind]
    )
    return IdempotencyEvidence(
        id=ref,
        role=role,
        operand=operand,
        selector=selector,
        upstream_observation_id=observation,
        operation_intent_id=event.intent_id,
        operation_request_message_id=event.request_message_id,
        upstream_resource_id=resource.id,
        resource_group_id=resource.group_id,
        origin_scope_id=event.origin_scope_id,
        tenant_scope_id=event.tenant_scope_id,
    )


class _Collector:
    def __init__(self, run, limits):
        self.run = run
        self.limits = limits
        self.operands = {o.request_slot: o.evidence for o in run.outcomes if o.evidence}
        self.evidence_count = len(self.operands)
        self.evaluations = []
        self.candidates = []
        self.proofs = []
        self.diagnostics = []
        self.exhausted = set()
        self.suppressed_candidates = 0
        self.suppressed_evaluations = 0
        self.suppressed_diagnostics = 0
        self.groups = 0
        self.truncated = False
        self.finished = 0

    def issue(self, code, profile_ref):
        if (
            len(self.diagnostics) + len(self.run.diagnostics)
            < self.run.options.max_diagnostics
        ):
            self.diagnostics.append(
                IdempotencyDiagnostic(code=code, profile_ref=profile_ref)
            )
        else:
            self.suppressed_diagnostics += 1
            self.exhausted.add("diagnostics")

    def emit(
        self,
        p,
        verdict,
        reason,
        occurrence=None,
        other=None,
        proof=None,
        supporting=(),
        candidate=None,
        local_roles=(),
    ):
        if len(self.evaluations) >= self.limits.max_evaluations:
            self.exhausted.add("evaluations")
            self.truncated = True
            return False
        operation_id = selector = None
        local_evidence = ()
        if verdict == "not_applicable":
            if reason in ("different_method", "different_route"):
                if self.evidence_count >= self.run.options.max_evidence:
                    verdict, reason = "indeterminate", "evidence_limit"
                    self.exhausted.add("evidence")
                    self.suppressed_evaluations += 1
                else:
                    event = self.run.events[occurrence][1]
                    operation_id = event.request_message_id
                    selector = f"/log/entries/{event.position}/request/" + (
                        "method" if reason == "different_method" else "url"
                    )
                    self.evidence_count += 1
            elif (
                local_roles
                and len(local_roles)
                <= self.run.options.max_evidence - self.evidence_count
            ):
                local_evidence = tuple(
                    _evidence(self.run, role, self.operands[slot])
                    for role, slot in local_roles
                )
                self.evidence_count += len(local_evidence)
            else:
                verdict = "indeterminate"
                if local_roles:
                    reason = "evidence_limit"
                    self.exhausted.add("evidence")
                    self.suppressed_evaluations += 1
        self.evaluations.append(
            IdempotencyEvaluation(
                profile_ref=p,
                occurrence_id=occurrence,
                other_occurrence_id=other,
                outcome=verdict,
                reason=reason,
                window_proof_id=proof,
                supporting=supporting,
                candidate_id=candidate,
                local_evidence=local_evidence,
                operation_request_message_id=operation_id,
                operation_selector=selector,
            )
        )
        if verdict == "indeterminate":
            self.issue(reason, p)
        return True

    def member_proof(self, occurrence, roles):
        event = self.run.events[occurrence][1]
        base = f"/log/entries/{event.position}"
        return AttemptProof(
            occurrence_id=occurrence,
            request_message_id=event.request_message_id,
            response_message_id=event.response_message_id,
            method_selector=base + "/request/method",
            route_selector=base + "/request/url",
            status_selector=base + "/response/status",
            evidence=tuple(
                _evidence(self.run, role, self.operands[slot]) for role, slot in roles
            ),
        )

    def group(self, p, profile, digest, members):
        run = self.run
        occurrences = tuple(a.attempt.occurrence_id for a, _ in members)
        assessments = tuple(e for _, e in members)
        plan = effects.plan_window_group(
            run,
            assessments,
            max_members=self.limits.max_group_members,
            remaining_evaluations=self.limits.max_evaluations - len(self.evaluations),
        )
        if plan.decision != "ready":
            if plan.reason == "evaluation_limit":
                self.exhausted.add("evaluations")
                self.truncated = True
            if plan.reason == "group_members_limit":
                self.exhausted.add("group_members")
            self.emit(p, "indeterminate", plan.reason, occurrences[0])
            return
        # Resolve all group checks before emitting any pair. Shared group
        # proof includes even members outside a selected representative pair.
        decisions = []
        for a, b in plan.pairs:
            verdict, reason = effects.compare_effects(
                run, assessments[a].effect, assessments[b].effect
            )
            decisions.append((a, b, verdict, reason))
            if "comparisons" in run.exhausted:
                self.truncated = True
                self.emit(
                    p,
                    "indeterminate",
                    "comparison_limit",
                    occurrences[a],
                    occurrences[b],
                )
                return
        proof = None
        # Three extra source refs per member establish method, route and
        # response status; these consume the same evidence allowance.
        proof_cost = sum(len(e.effect.roles) + 3 for e in assessments)
        for a, b, verdict, reason in decisions:
            if verdict not in ("potential_duplicate", "consistent_with_observations"):
                self.emit(p, verdict, reason, occurrences[a], occurrences[b])
                continue
            candidate = verdict == "potential_duplicate"
            cap = None
            references = len(assessments[a].effect.roles) + len(
                assessments[b].effect.roles
            )
            cost = references + (proof_cost if proof is None else 0)
            if candidate and len(self.candidates) >= self.limits.max_candidates:
                cap = "candidates"
            elif cost > run.options.max_evidence - self.evidence_count:
                cap = "evidence"
            if cap:
                self.exhausted.add(cap)
                if candidate:
                    self.suppressed_candidates += 1
                else:
                    self.suppressed_evaluations += 1
                self.emit(
                    p, "indeterminate", cap + "_limit", occurrences[a], occurrences[b]
                )
                continue
            if proof is None:
                rows = tuple(
                    self.member_proof(o, e.effect.roles)
                    for o, e in zip(occurrences, assessments, strict=True)
                )
                proof = WindowProof(
                    id=identity(
                        "idempotency-window-proof-v1",
                        digest,
                        *(ev.id for row in rows for ev in row.evidence),
                    ),
                    profile_ref=p,
                    members=rows,
                    ttl_ms=profile.ttl_ms,
                    start_uncertainty_ms=profile.start_uncertainty_ms,
                    admission_uncertainty_ms=profile.admission_uncertainty_ms,
                )
                self.proofs.append(proof)
                self.evidence_count += proof_cost
            supporting = tuple(
                ev.id for i in (a, b) for ev in proof.members[i].evidence
            )
            self.evidence_count += references
            if candidate:
                cid = identity(
                    "stateful-security-candidate-v1",
                    digest,
                    profile.rule_id,
                    profile.rule_version,
                    "idempotency",
                    *supporting,
                )
                self.candidates.append(
                    IdempotencyCandidate(
                        id=cid,
                        semantic_profile_id=digest,
                        profile_id=profile.profile_id,
                        profile_version=profile.version,
                        rule_id=profile.rule_id,
                        rule_version=profile.rule_version,
                        window_proof_id=proof.id,
                        supporting=supporting,
                    )
                )
                self.emit(
                    p,
                    "candidate",
                    reason,
                    occurrences[a],
                    occurrences[b],
                    proof.id,
                    candidate=cid,
                )
            else:
                self.emit(
                    p,
                    verdict,
                    reason,
                    occurrences[a],
                    occurrences[b],
                    proof.id,
                    supporting,
                )

    def evaluate_profile(self, p, profile, digest, index):
        run = self.run
        groups = {}
        attempt_groups = {}
        # Unknown relevant membership taints the entire profile. Known
        # inapplicable routes/methods are excluded by positive observations.
        # Group by scope/key/window first, NOT retry semantics, so a changed
        # request or contradictory count cannot be hidden in another group.
        tainted = False
        for occurrence in run.events:
            if len(self.evaluations) >= self.limits.max_evaluations:
                self.exhausted.add("evaluations")
                self.truncated = True
                return False
            a = attempts.prepare_attempt(run, profile, index, occurrence)
            if a.attempt is None:
                if a.decision != "not_applicable":
                    tainted = True
                self.emit(p, a.decision, a.reason, occurrence)
                if "comparisons" in run.exhausted or run.meter.exhausted:
                    self.truncated = True
                    return False
                continue
            # Outside/uncertain membership is retained in its own claimed
            # window group as unresolved counterevidence, not dropped.
            try:
                key = (
                    a.attempt.scope,
                    effects._typed_key(run, a.attempt.key_slot),
                    effects._typed_key(run, a.attempt.window_slot),
                )
                attempt_key = (
                    a.attempt.scope,
                    effects._typed_key(run, a.attempt.attempt_slot),
                )
                previous = attempt_groups.setdefault(attempt_key, key)
                if previous != key:
                    # An attempt cannot establish independent retry membership
                    # in two distinct key/windows under the same declaration.
                    tainted = True
            except FoundationError as exc:
                if exc.args != ("comparison_limit",):
                    raise
                self.emit(p, "indeterminate", "comparison_limit", occurrence)
                self.truncated = True
                return False
            if key not in groups:
                if self.groups >= self.limits.max_groups:
                    self.exhausted.add("groups")
                    self.truncated = True
                    self.emit(p, "indeterminate", "groups_limit", occurrence)
                    return False
                groups[key] = []
                self.groups += 1
            group = groups[key]
            if len(group) >= self.limits.max_group_members:
                self.exhausted.add("group_members")
                self.truncated = True
                self.emit(p, "indeterminate", "group_members_limit", occurrence)
                return False
            final = (
                effects.prepare_final_effect(run, profile, index, a.attempt)
                if a.decision == "ready"
                else effects._EffectAssessment(a.decision, a.reason)
            )
            group.append((a, final))
            if "comparisons" in run.exhausted or run.meter.exhausted:
                self.truncated = True
                self.emit(
                    p,
                    "indeterminate",
                    "comparison_limit"
                    if "comparisons" in run.exhausted
                    else "operand_limit",
                    occurrence,
                )
                return False
        if tainted:
            self.emit(p, "indeterminate", "group_membership_unknown")
            return True
        for members in groups.values():
            if len(self.evaluations) >= self.limits.max_evaluations:
                self.exhausted.add("evaluations")
                self.truncated = True
                return False
            if len(members) == 1:
                a, e = members[0]
                self.emit(
                    p,
                    e.decision if e.decision != "ready" else "indeterminate",
                    e.reason if e.decision != "ready" else "missing_retry",
                    a.attempt.occurrence_id,
                    local_roles=a.attempt.roles if a.reason == "outside_window" else (),
                )
            else:
                self.group(p, profile, digest, members)
            if self.truncated or "comparisons" in run.exhausted:
                self.truncated = True
                return False
        return True

    def collect(self, profiles, digests, reservation):
        run = self.run
        if (
            run.bundle is not None
            and run.manifest is not None
            and run.status != "failed"
        ):
            if not _membership_complete(run):
                self.truncated = True
                self.emit(0, "indeterminate", "incomplete_observation_set")
            elif self.limits.max_evaluations == 0:
                self.exhausted.add("evaluations")
                self.truncated = True
            else:
                index = build_index(run)
                for p, (profile, digest) in enumerate(
                    zip(profiles, digests, strict=True)
                ):
                    if not self.evaluate_profile(p, profile, digest, index):
                        break
                    self.finished += 1
        foundation = run.analysis()
        self.exhausted.update(foundation.summary.exhausted)
        counts = Counter(e.outcome for e in self.evaluations)
        status = run.status
        if status != "failed" and (
            counts["indeterminate"] or self.exhausted or self.finished < len(profiles)
        ):
            status = "partial"
        return IdempotencyAnalysis(
            status=status,
            manifest=run.manifest,
            coverage=run.coverage,
            foundation_summary=foundation.summary,
            limits=self.limits,
            reservation=reservation,
            profiles=tuple(
                ProfileReference(
                    profile_id=p.profile_id, version=p.version, semantic_id=d
                )
                for p, d in zip(profiles, digests, strict=True)
            ),
            window_proofs=tuple(self.proofs),
            evaluations=tuple(self.evaluations),
            candidates=tuple(self.candidates),
            diagnostics=tuple(
                IdempotencyDiagnostic(code=d.code) for d in run.diagnostics
            )
            + tuple(self.diagnostics),
            summary=IdempotencySummary(
                evaluations=len(self.evaluations),
                candidates=len(self.candidates),
                consistent=counts["consistent_with_observations"],
                indeterminate=counts["indeterminate"],
                not_applicable=counts["not_applicable"],
                comparisons=run.comparisons,
                evidence_references=self.evidence_count,
                groups=self.groups,
                skipped_profiles=len(profiles) - self.finished,
                suppressed_candidates=self.suppressed_candidates,
                suppressed_evaluations=self.suppressed_evaluations,
                suppressed_diagnostics=self.suppressed_diagnostics
                + run.suppressed_diagnostics,
                evaluation_truncated=self.truncated,
                exhausted=tuple(sorted(self.exhausted)),
            ),
        )


def analyze_idempotency(
    import_result, requests=(), *, profiles, profile, policy, options=None, limits=None
):
    """Analyze declared observed retry/effect relations, not backend executions."""
    diag_limit = 64
    try:
        options = validated_options(FoundationOptions() if options is None else options)
        diag_limit = options.max_diagnostics
        limits = IdempotencyLimits() if limits is None else limits
        if type(limits) is not IdempotencyLimits:
            raise FoundationError("invalid_config")
        limits = IdempotencyLimits(**dict(limits))
        if type(profiles) is not tuple or not 1 <= len(profiles) <= limits.max_profiles:
            raise FoundationError("invalid_profile")
        prepared = tuple(
            sorted(
                (
                    prepare_profile(
                        p, profile, policy, max_profile_bytes=options.max_config_bytes
                    )
                    for p in profiles
                ),
                key=lambda item: item[0].profile_id,
            )
        )
        profiles, workflows, policies, digests = zip(*prepared, strict=True)
        workflow, privacy = workflows[0], policies[0]
        if len({p.profile_id for p in profiles}) != len(profiles) or any(
            w != workflow or p != privacy
            for w, p in zip(workflows, policies, strict=True)
        ):
            raise FoundationError("invalid_profile")
        reservation, base = _reserve(
            import_result, requests, options, workflow, privacy, limits, len(profiles)
        )
        with _own_run(
            import_result, requests, options=options, profile=workflow, policy=privacy
        ) as run:
            if run.bundle is not None and (
                run.bundle.config.profile != workflow
                or run.bundle.config.policy != privacy
                or run.bundle.config.options != options
                or run.manifest.reservation != base
            ):
                raise FoundationError("dependency_mismatch")
            return _Collector(run, limits).collect(profiles, digests, reservation)
    except FoundationError as exc:
        code = exc.args[0]
        exhausted = {
            "aggregate_limit": "aggregate",
            "input_limit": "input",
            "request_limit": "requests",
            "config_limit": "config",
        }.get(code)
        if exhausted:
            return IdempotencyAnalysis(
                status="partial",
                diagnostics=(IdempotencyDiagnostic(code=code),) if diag_limit else (),
                summary=IdempotencySummary(
                    exhausted=tuple(
                        sorted(
                            {exhausted} | ({"diagnostics"} if not diag_limit else set())
                        )
                    ),
                    suppressed_diagnostics=int(not diag_limit),
                    evaluation_truncated=True,
                ),
            )
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        RecursionError,
        OverflowError,
    ):
        pass
    return IdempotencyAnalysis(
        status="failed",
        diagnostics=(IdempotencyDiagnostic(code="invalid_config_or_dependency"),)
        if diag_limit
        else (),
        summary=IdempotencySummary(
            suppressed_diagnostics=int(not diag_limit),
            exhausted=() if diag_limit else ("diagnostics",),
        ),
    )
