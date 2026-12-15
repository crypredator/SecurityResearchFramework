"""Exact local target-rule candidates, never full-question verdicts."""

from dataclasses import dataclass
from typing import Literal

from srf.analyzers.hypothesis_feature_context import _OPTIONS
from srf.analyzers.question_obligations import (
    QuestionObligationReport,
    project_question_obligations,
)
from srf.analyzers.research_review import build_research_review
from srf.analyzers.semantic_response import _json_body
from srf.integrations.http.models import ImportResult
from srf.knowledge.rule_registry import RuleRegistry, descriptor_digest
from srf.knowledge.scope_import import AcceptedScope, classify_import_scope
from srf.knowledge.scope_models import ScopeManifest
from srf.knowledge.source_replay import SourceReplayReport, _replay_verified

from .context_reasoning import ReasoningScenario
from .guided_verification import list_verification_options, prepare_verification
from .policy_premise_adapter import PolicyPremiseAnalysis, reason_over_policy_premises
from .scoped_reasoning import ReasoningSelection

_RELATED = {
    ("identity_policy", "object_policy"): ("I01.owner-only-read.v1", "owner_only_read"),
    ("response_identity", "object_policy"): (
        "I01.owner-only-read.v1",
        "owner_only_read",
    ),
    ("delivery", "property_policy"): (
        "I03.protected-field-read.v1",
        "role_only_field_read",
    ),
    ("delivery", "sensitive_policy"): (
        "D01.restricted-credential-read.v1",
        "owner_only_credential_read",
    ),
    ("capability", "function_policy"): (
        "I02.privileged-read.v1",
        "role_only_operation_read",
    ),
    ("capability", "property_policy"): (
        "I03.protected-field-read.v1",
        "role_only_field_read",
    ),
}


@dataclass(frozen=True, repr=False)
class QuestionRuleBinding:
    question_id: str
    status: Literal["RELATED_TARGET_ONLY", "UNSUPPORTED"]
    diagnostic: str
    target_occurrence_id: str
    target_position: int
    original_members: tuple[str, ...]
    excluded_members: tuple[str, ...]
    rule_id: str | None = None
    revision: int | None = None
    descriptor_digest: str | None = None
    security_property: str | None = None
    required_member_locators: int | None = None
    protected_ordinals: tuple[int, ...] = ()
    root_locator_status: Literal["NOT_INSPECTED", "AVAILABLE", "UNAVAILABLE"] = (
        "NOT_INSPECTED"
    )
    integer_root_ordinals: tuple[int, ...] = ()


@dataclass(frozen=True, repr=False)
class QuestionRuleReport:
    replay: SourceReplayReport
    obligations: QuestionObligationReport
    bindings: tuple[QuestionRuleBinding, ...]
    semantic_equivalence_verified: Literal[False] = False
    suppression_allowed: Literal[False] = False


@dataclass(frozen=True, repr=False)
class QuestionRuleReasoning:
    report: QuestionRuleReport
    binding: QuestionRuleBinding
    native: PolicyPremiseAnalysis
    resource_locator_type: Literal["integer", "string", "boolean"]
    explicit_numeric_domain_required: bool
    conclusion_scope: Literal["NATIVE_TARGET_PROPOSITION_ONLY"] = (
        "NATIVE_TARGET_PROPOSITION_ONLY"
    )


def _fresh_bindings(source, raw, manifest, acceptance):
    fresh, replay = _replay_verified(source, raw=raw)
    scope = classify_import_scope(manifest, fresh, acceptance)
    if not scope.import_complete or not scope.all_observed_requests_match:
        raise ValueError("question_rule_scope_not_fully_matched")
    review = build_research_review(
        fresh, manifest=manifest, acceptance=scope.acceptance
    )
    obligations = project_question_obligations(review)
    catalog = list_verification_options(fresh)
    options = {o.rule: o for o in catalog.rules}
    registry = RuleRegistry()
    positions = {e.occurrence_id: i for i, e in enumerate(fresh.exchanges)}
    transport = {
        r.transport.occurrence_id: r.transport for r in review.policy.base.context.rows
    }
    inv = review.inventory
    contrasts = {
        q.id: q for q in (*inv.response_identity.questions, *inv.capabilities.questions)
    }
    deliveries = {q.id: q for q in review.policy.questions}
    anchors = {a.signal_id: a for a in review.policy.delivery.anchors}
    rows = []
    remaining = _OPTIONS.max_total_json_bytes
    locator_hints = {}
    for q in obligations.rows:
        target = q.target_occurrence_id
        members = q.occurrence_ids + q.intervening_ids
        common = dict(
            question_id=q.question_id,
            target_occurrence_id=target,
            target_position=positions[target],
            original_members=members,
        )
        related = _RELATED.get((q.family, q.kind))
        reason = "no_equivalent_native_property"
        protected = ()
        if related is not None:
            rule, prop = related
            record = registry.latest(rule)
            option = options.get(rule)
            row = transport[target]
            contrast = contrasts.get(q.question_id)
            if contrast is not None and contrast.target_object_path:
                reason = "nested_target_not_supported"
            elif rule == "D01.restricted-credential-read.v1" and not any(
                anchors[s].data_class == "credential"
                for s in deliveries[q.question_id].signal_ids
            ):
                reason = "no_credential_class_anchor"
            elif (
                catalog.status != "ready" or option is None or not option.matching_shape
            ):
                reason = "native_shape_unavailable"
            elif (
                row.method != "GET"
                or row.response_status != 200
                or row.redirect_observed
            ):
                reason = "target_shape_unavailable"
            elif (
                record is None
                or record.review != "reviewed_builtin"
                or record.provenance != "compiled_native_catalog"
                or record.native_rule_id != rule
                or record.dispatch_enabled is not False
                or record.digest != descriptor_digest(record.descriptor)
                or record.descriptor.security_property != prop
                or record.descriptor.capability != "existing_evidence_gate"
                or record.descriptor.method != "GET"
                or record.descriptor.exchange_count != 1
                or option.required_exchanges != 1
                or option.required_member_locators
                != (1 if rule == "D01.restricted-credential-read.v1" else 2)
            ):
                reason = "native_descriptor_mismatch"
            else:
                if q.family == "capability" and q.kind == "property_policy":
                    protected = tuple(
                        sorted({b for _, b in contrast.field_pairs if b <= 511})
                    )
                    if not protected:
                        rows.append(
                            QuestionRuleBinding(
                                **common,
                                status="UNSUPPORTED",
                                excluded_members=members,
                                diagnostic="target_ordinal_out_of_range",
                            )
                        )
                        continue
                if target not in locator_hints:
                    response = tuple(
                        m
                        for m in fresh.exchanges[positions[target]].messages
                        if m.core.direction == "response"
                    )
                    root_status, integers = "UNAVAILABLE", ()
                    if (
                        len(response) == 1
                        and response[0].core.id == row.response_message_id
                    ):
                        root, parsed, used = _json_body(
                            response[0], _OPTIONS, remaining
                        )
                        remaining = max(0, remaining - used)
                        if parsed == "parsed" and type(root) is dict:
                            root_status = "AVAILABLE"
                            integers = tuple(
                                i
                                for i, value in enumerate(root.values())
                                if i <= 511 and type(value) is int
                            )
                    locator_hints[target] = (root_status, integers)
                root_status, integers = locator_hints[target]
                rows.append(
                    QuestionRuleBinding(
                        **common,
                        status="RELATED_TARGET_ONLY",
                        root_locator_status=root_status,
                        integer_root_ordinals=integers,
                        excluded_members=tuple(ref for ref in members if ref != target),
                        diagnostic="independent_context_and_explicit_locators_required",
                        rule_id=rule,
                        revision=record.descriptor.revision,
                        descriptor_digest=record.digest,
                        security_property=prop,
                        required_member_locators=option.required_member_locators,
                        protected_ordinals=protected,
                    )
                )
                continue
        rows.append(
            QuestionRuleBinding(
                **common,
                status="UNSUPPORTED",
                excluded_members=members,
                diagnostic=reason,
            )
        )
    return fresh, QuestionRuleReport(replay, obligations, tuple(rows))


def review_question_rule_bindings(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
) -> QuestionRuleReport:
    """List related target propositions with no inferred applicability."""
    return _fresh_bindings(source, raw, manifest, acceptance)[1]


def reason_over_question_rule(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    question_id: str,
    rule_id: str,
    member_ordinals: tuple[int, ...],
    scenarios: tuple[ReasoningScenario, ...] = (ReasoningScenario(),),
) -> QuestionRuleReasoning:
    """Run the existing conditional native adapter for an explicit target only."""
    if (
        type(question_id) is not str
        or len(question_id) != 64
        or type(rule_id) is not str
        or len(rule_id) > 96
    ):
        raise ValueError("invalid_question_rule_selection")
    fresh, report = _fresh_bindings(source, raw, manifest, acceptance)
    binding = next((b for b in report.bindings if b.question_id == question_id), None)
    if (
        binding is None
        or binding.status != "RELATED_TARGET_ONLY"
        or binding.rule_id != rule_id
    ):
        raise ValueError("invalid_question_rule_selection")
    if (
        type(member_ordinals) is not tuple
        or len(member_ordinals) != binding.required_member_locators
        or any(type(i) is not int or not 0 <= i <= 511 for i in member_ordinals)
        or len(set(member_ordinals)) != len(member_ordinals)
    ):
        raise ValueError("invalid_question_rule_locators")
    exchange = fresh.exchanges[binding.target_position]
    responses = tuple(m for m in exchange.messages if m.core.direction == "response")
    question = next(q for q in report.obligations.rows if q.question_id == question_id)
    requests = tuple(m for m in exchange.messages if m.core.direction == "request")
    if (
        exchange.occurrence_id != binding.target_occurrence_id
        or len(requests) != 1
        or len(responses) != 1
        or (exchange.occurrence_id, requests[0].core.id, responses[0].core.id)
        not in question.messages
    ):
        raise ValueError("invalid_question_rule_target")
    root, parsed, _ = _json_body(responses[0], _OPTIONS, _OPTIONS.max_total_json_bytes)
    if parsed != "parsed" or type(root) is not dict:
        raise ValueError("invalid_question_rule_locators")
    fields = tuple(root.items())
    if any(
        i >= len(fields) or type(fields[i][1]) not in (str, int, bool)
        for i in member_ordinals
    ):
        raise ValueError("invalid_question_rule_locators")
    if binding.protected_ordinals and (
        member_ordinals[1] not in binding.protected_ordinals
        or fields[member_ordinals[0]][0] != "id"
    ):
        raise ValueError("invalid_question_rule_locators")
    positions = (binding.target_position,)
    plan = prepare_verification(fresh, rule=rule_id, positions=positions)
    if plan.status != "context_required" or plan.required_member_locators != len(
        member_ordinals
    ):
        raise ValueError("invalid_question_rule_target")
    selection = ReasoningSelection(
        rule_id=rule_id,
        revision=binding.revision,
        descriptor_digest=binding.descriptor_digest,
        positions=positions,
        member_ordinals=member_ordinals,
    )
    native = reason_over_policy_premises(
        fresh,
        raw=raw,
        manifest=manifest,
        acceptance=report.obligations.acceptance,
        selection=selection,
        scenarios=scenarios,
    )
    reasoning = native.context_reasoning
    if (
        reasoning.replay != report.replay
        or reasoning.acceptance != report.obligations.acceptance
        or reasoning.selection != selection
        or reasoning.occurrence_ids != (binding.target_occurrence_id,)
    ):
        raise ValueError("invalid_question_rule_native_binding")
    locator_type = {str: "string", int: "integer", bool: "boolean"}[
        type(fields[member_ordinals[0]][1])
    ]
    return QuestionRuleReasoning(
        report, binding, native, locator_type, locator_type == "integer"
    )
