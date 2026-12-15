"""Selected-target evidence requirements; never dispatch or infer missing actions."""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest
from srf.knowledge.source_replay import SourceReplayReport, _replay_verified

from .business_invariant_review import _context_key, _ledger, _state
from .question_obligations import project_question_obligations
from .research_review import build_research_review
from .response_identity_contrasts import _context, _prepare_response_frames
from .workflow_correlation import _temporal_bounds

Goal = Literal[
    "object_policy",
    "tenant_policy",
    "function_policy",
    "property_policy",
    "business_transition",
    "business_repeat",
]
Status = Literal[
    "OBSERVED_SHAPE",
    "LINKED_REVIEW",
    "POSSIBLE_CONTEXT_ONLY",
    "NOT_OBSERVED",
    "UNAVAILABLE",
    "INDEPENDENT_REQUIRED",
]
Code = Literal[
    "target_observation",
    "prior_context_read",
    "prior_state_read",
    "post_state_read",
    "prior_mutation",
    "baseline_state_read",
    "independent_policy",
    "subject_resource_binding",
    "schema_semantics",
    "backend_effect_and_causality",
    "intervening_context",
]
_READ = frozenset(
    ("object_policy", "tenant_policy", "function_policy", "property_policy")
)
_RELATIONS = {
    "business_transition": "transition_outside_advertised_set",
    "business_repeat": "repeated_equal_request_observed_increment",
}
_MAX_MEMBERS = 8
_MAX_ROWS = 2048


class EvidenceMember(DomainModel):
    occurrence_id: Digest
    request_id: Digest
    response_id: Digest

    @model_validator(mode="after")
    def distinct_messages(self):
        if self.request_id == self.response_id:
            raise ValueError("invalid_evidence_member")
        return self


class EvidenceRequirement(DomainModel):
    code: Code
    status: Status
    members: Annotated[tuple[EvidenceMember, ...], Field(max_length=_MAX_MEMBERS)] = ()
    matching_count: Annotated[int, Field(ge=0, le=_MAX_ROWS)] = 0

    @model_validator(mode="after")
    def consistent(self):
        positive = self.status in (
            "OBSERVED_SHAPE",
            "LINKED_REVIEW",
            "POSSIBLE_CONTEXT_ONLY",
        )
        if (
            len(self.members) != min(self.matching_count, _MAX_MEMBERS)
            or len({m.occurrence_id for m in self.members}) != len(self.members)
            or positive != bool(self.members)
        ):
            raise ValueError("invalid_requirement_members")
        return self


def _codes(goal):
    if goal in _READ:
        return (
            "target_observation",
            "prior_context_read",
            "schema_semantics",
            "subject_resource_binding",
            "independent_policy",
        )
    shared = (
        "prior_state_read",
        "post_state_read",
        "subject_resource_binding",
        "independent_policy",
        "backend_effect_and_causality",
        "intervening_context",
    )
    if goal == "business_repeat":
        return ("target_observation", "baseline_state_read", "prior_mutation", *shared)
    return ("target_observation", *shared)


class TargetEvidencePlan(DomainModel):
    replay: SourceReplayReport
    acceptance: AcceptedScope
    target: EvidenceMember
    goal: Goal
    order_available: bool
    question_ids: Annotated[tuple[Digest, ...], Field(max_length=8192)]
    linked_intervening_members: Annotated[
        tuple[EvidenceMember, ...], Field(max_length=8)
    ] = ()
    requirements: Annotated[tuple[EvidenceRequirement, ...], Field(max_length=10)]
    authorization_verified: Literal[False] = False
    applicability_verified: Literal[False] = False
    effect_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False
    suppression_allowed: Literal[False] = False
    proof_sufficiency_verified: Literal[False] = False

    @field_validator(
        "authorization_verified",
        "applicability_verified",
        "effect_verified",
        "finding_created",
        "dispatch_enabled",
        "suppression_allowed",
        "proof_sufficiency_verified",
        mode="before",
    )
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        if (
            (self.replay.case_digest, self.replay.receipt_id, self.replay.blob_id)
            != (
                self.acceptance.case_digest,
                self.acceptance.receipt_id,
                self.acceptance.blob_id,
            )
            or self.question_ids != tuple(sorted(set(self.question_ids)))
            or tuple(r.code for r in self.requirements) != _codes(self.goal)
        ):
            raise ValueError("invalid_evidence_plan")
        if not self.order_available and any(
            r.status in ("NOT_OBSERVED", "POSSIBLE_CONTEXT_ONLY", "LINKED_REVIEW")
            for r in self.requirements
        ):
            raise ValueError("invalid_evidence_order")
        if (
            any(r.status == "LINKED_REVIEW" for r in self.requirements)
            and not self.question_ids
        ):
            raise ValueError("invalid_evidence_links")
        independent = {
            "independent_policy",
            "subject_resource_binding",
            "schema_semantics",
            "backend_effect_and_causality",
            "intervening_context",
        }
        seen = {self.target.occurrence_id: self.target}
        for requirement in self.requirements:
            if (
                (requirement.code in independent)
                != (requirement.status == "INDEPENDENT_REQUIRED")
                or requirement.matching_count > self.replay.exchange_count
                or (
                    requirement.code == "target_observation"
                    and (
                        requirement.status not in ("OBSERVED_SHAPE", "UNAVAILABLE")
                        or (
                            requirement.members
                            and requirement.members != (self.target,)
                        )
                    )
                )
                or (
                    requirement.code != "target_observation"
                    and (
                        requirement.status == "OBSERVED_SHAPE"
                        or self.target.occurrence_id
                        in {m.occurrence_id for m in requirement.members}
                    )
                )
            ):
                raise ValueError("invalid_evidence_requirement")
            for member in requirement.members:
                if seen.setdefault(member.occurrence_id, member) != member:
                    raise ValueError("invalid_evidence_membership")
        if self.linked_intervening_members and (
            self.goal in _READ
            or not self.question_ids
            or len({m.occurrence_id for m in self.linked_intervening_members})
            != len(self.linked_intervening_members)
            or set(seen) & {m.occurrence_id for m in self.linked_intervening_members}
        ):
            raise ValueError("invalid_intervening_members")
        seen.update((m.occurrence_id, m) for m in self.linked_intervening_members)
        if len(seen) > self.replay.exchange_count or len(
            {msg for m in seen.values() for msg in (m.request_id, m.response_id)}
        ) != 2 * len(seen):
            raise ValueError("invalid_evidence_membership")
        return self


def plan_target_evidence(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    target_occurrence_id: str,
    goal: Goal,
) -> TargetEvidencePlan:
    """Bounded plan for a user-selected target, even when no question exists."""
    if (
        type(goal) is not str
        or goal not in _READ | _RELATIONS.keys()
        or type(target_occurrence_id) is not str
        or len(target_occurrence_id) != 64
    ):
        raise ValueError("invalid_evidence_selection")
    fresh, replay = _replay_verified(source, raw=raw)
    scope = classify_import_scope(manifest, fresh, acceptance)
    if not scope.import_complete or not scope.all_observed_requests_match:
        raise ValueError("evidence_scope_not_fully_matched")
    exchanges = tuple(sorted(fresh.exchanges, key=lambda e: e.position))
    by_ref = {e.occurrence_id: e for e in exchanges}
    if target_occurrence_id not in by_ref:
        raise ValueError("invalid_evidence_selection")
    target = by_ref[target_occurrence_id]
    requests = {}
    members = {}
    bounds = {}
    for e in exchanges:
        request, response = sorted(e.messages, key=lambda m: m.core.position)
        if request.core.direction != "request" or response.core.direction != "response":
            raise ValueError("invalid_evidence_source")
        requests[e.occurrence_id] = request
        members[e.occurrence_id] = EvidenceMember(
            occurrence_id=e.occurrence_id,
            request_id=request.core.id,
            response_id=response.core.id,
        )
        bounds[e.occurrence_id] = _temporal_bounds(e)
    order = all(b is not None for b in bounds.values()) and all(
        bounds[a.occurrence_id][1] < bounds[b.occurrence_id][0]
        for a, b in zip(exchanges, exchanges[1:])
    )
    review = build_research_review(
        fresh, manifest=manifest, acceptance=scope.acceptance
    )
    obligations = project_question_obligations(review)
    prepared = _prepare_response_frames(fresh, scope, review.policy.base)
    frames = {f.ref: f for f in prepared.frames}
    effects = {r.occurrence_id: r for r in review.inventory.effects.context.rows}
    read = goal in _READ
    target_request = requests[target_occurrence_id]
    key = _context(target_request) if read else _context_key(target_request)
    method = target_request.method
    target_effect = effects.get(target_occurrence_id)
    valid = (
        target_occurrence_id in frames
        if read
        else target_effect is not None
        and target_effect.role == "mutation_response"
        and target_effect.response_status in (200, 201)
        and method in (("POST",) if goal == "business_repeat" else ("PATCH", "PUT"))
    )
    valid = bool(valid and key is not None)
    if read:
        questions = tuple(
            q
            for q in obligations.rows
            if q.target_occurrence_id == target_occurrence_id and q.kind == goal
        )
        linked = {
            ref
            for q in questions
            if q.family in ("response_identity", "capability")
            for ref in q.occurrence_ids
            if ref != target_occurrence_id
        }
    else:
        questions = tuple(
            q
            for q in review.inventory.invariants.questions
            if q.target_occurrence_id == target_occurrence_id
            and q.relation == _RELATIONS[goal]
        )
        linked = set()
    ids = tuple(sorted(q.question_id if read else q.id for q in questions))
    rows = {}

    def add(code, status, refs=()):
        ordered = tuple(sorted(set(refs), key=lambda ref: by_ref[ref].position))
        rows[code] = EvidenceRequirement(
            code=code,
            status=status,
            members=tuple(members[ref] for ref in ordered[:_MAX_MEMBERS]),
            matching_count=len(ordered),
        )

    add(
        "target_observation",
        "OBSERVED_SHAPE" if valid else "UNAVAILABLE",
        (target_occurrence_id,) if valid else (),
    )

    def candidates(code, side, wanted, shape, linked_refs=(), before_position=None):
        if not valid or not order:
            add(code, "UNAVAILABLE")
            return ()
        if linked_refs:
            add(code, "LINKED_REVIEW", linked_refs)
            return tuple(linked_refs)
        found = []
        uncertain = False
        for e in exchanges:
            ref = e.occurrence_id
            if (
                (side == "before" and e.position >= target.position)
                or (side == "after" and e.position <= target.position)
                or (before_position is not None and e.position >= before_position)
            ):
                continue
            req = requests[ref]
            if req.method != wanted or (not read and req.url != target_request.url):
                continue
            other = _context(req) if read else _context_key(req)
            if other is None:
                uncertain = True
                continue
            if other != key:
                continue
            if shape(ref):
                found.append(ref)
            else:
                uncertain = True
        add(
            code,
            "POSSIBLE_CONTEXT_ONLY"
            if found
            else "UNAVAILABLE"
            if uncertain
            else "NOT_OBSERVED",
            found,
        )
        return tuple(found)

    if read:
        candidates(
            "prior_context_read", "before", "GET", lambda ref: ref in frames, linked
        )
        add("schema_semantics", "INDEPENDENT_REQUIRED")
    else:

        def snapshot(ref):
            frame = frames.get(ref)
            return frame is not None and (
                _ledger(frame.root) is not None
                if goal == "business_repeat"
                else _state(frame.root.get("state"))
            )

        def linked_at(index):
            return {q.occurrence_ids[index] for q in questions}

        candidates("prior_state_read", "before", "GET", snapshot, linked_at(-3))
        candidates("post_state_read", "after", "GET", snapshot, linked_at(-1))
        if goal == "business_repeat":
            prior = candidates(
                "prior_mutation",
                "before",
                "POST",
                lambda ref: (
                    ref in effects
                    and effects[ref].role == "mutation_response"
                    and effects[ref].response_status in (200, 201)
                ),
                linked_at(1),
            )
            if prior:
                candidates(
                    "baseline_state_read",
                    "before",
                    "GET",
                    snapshot,
                    linked_at(0),
                    before_position=max(by_ref[r].position for r in prior),
                )
            else:
                add("baseline_state_read", "UNAVAILABLE")
        add("backend_effect_and_causality", "INDEPENDENT_REQUIRED")
        add("intervening_context", "INDEPENDENT_REQUIRED")
    add("subject_resource_binding", "INDEPENDENT_REQUIRED")
    add("independent_policy", "INDEPENDENT_REQUIRED")
    return TargetEvidencePlan(
        replay=replay,
        acceptance=scope.acceptance,
        target=members[target_occurrence_id],
        goal=goal,
        order_available=order,
        question_ids=ids,
        linked_intervening_members=(
            tuple(members[ref] for ref in questions[0].intervening_ids)
            if not read and questions
            else ()
        ),
        requirements=tuple(rows[code] for code in _codes(goal)),
    )
