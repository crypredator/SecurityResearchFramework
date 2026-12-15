"""Exact-membership review grouping; not an independent evidence score."""

from collections import defaultdict
from dataclasses import dataclass, field

from .research_review import ResearchReview


@dataclass(frozen=True, repr=False)
class CrossEvidenceRow:
    occurrence_ids: tuple[str, ...]
    labels: tuple[str, ...]
    task_ids: tuple[str, ...]
    question_ids: tuple[str, ...]
    signal_ids: tuple[str, ...]
    reference_ids: tuple[str, ...]
    structural_ids: tuple[str, ...]
    business_ids: tuple[str, ...]
    effect_ids: tuple[str, ...]
    link_ids: tuple[str, ...]
    contrast_ids: tuple[str, ...]
    open_questions: tuple[str, ...]
    alternatives: tuple[str, ...]


@dataclass
class _Group:
    labels: set[str] = field(default_factory=set)
    task_ids: set[str] = field(default_factory=set)
    question_ids: set[str] = field(default_factory=set)
    signal_ids: set[str] = field(default_factory=set)
    reference_ids: set[str] = field(default_factory=set)
    structural_ids: set[str] = field(default_factory=set)
    business_ids: set[str] = field(default_factory=set)
    effect_ids: set[str] = field(default_factory=set)
    link_ids: set[str] = field(default_factory=set)
    contrast_ids: set[str] = field(default_factory=set)
    open_questions: set[str] = field(default_factory=set)
    alternatives: set[str] = field(default_factory=set)


def project_cross_evidence(review: ResearchReview) -> tuple[CrossEvidenceRow, ...]:
    """Group exact direct memberships, without graph expansion or evidence votes.

    Distinct passive signal IDs are deduplicated across native leads and
    delivery questions. Other ID namespaces remain separate. This does not
    establish independent sources, applicability or verified evidence.
    Only fresh source-bound reports are suitable for review.
    """
    if type(review) is not ResearchReview:
        raise ValueError("invalid_cross_evidence_report")
    # Recheck report consistency; this is not raw-source authentication.
    review = ResearchReview(**dict(review))
    app = review.inventory.application
    direct = defaultdict(set)
    for obs in app.graph.context.observations:
        for ref in obs.occurrence_ids:
            direct[ref].add((obs.kind, obs.id))
    references = defaultdict(list)
    for ref in app.references.observations:
        references[ref.occurrence_id].append(ref)
    for row in review.policy.base.context.rows:
        ref = row.transport.occurrence_id
        if {(g.kind, g.id) for g in row.graph} != direct[
            ref
        ] or row.references != tuple(sorted(references[ref], key=lambda r: r.id)):
            raise ValueError("invalid_cross_evidence_membership")
    groups = defaultdict(_Group)
    leads = {lead.id: lead for lead in review.queue.discovery.leads}
    for task in review.queue.tasks:
        g = groups[task.occurrence_ids]
        g.task_ids.add(task.id)
        g.open_questions.update(task.open_questions)
        for key in task.lead_ids:
            lead = leads[key]
            g.labels.add(lead.kind)
            g.signal_ids.update(lead.anchor_signal_ids)

    for evaluation in review.policy.base.evaluations:
        for q in evaluation.questions:
            g = groups[(evaluation.occurrence_id,)]
            g.question_ids.add(q.id)
            g.labels.add(q.kind)
            g.reference_ids.update(q.reference_ids)
            g.structural_ids.update(q.structural_ids)
            g.open_questions.update(q.unverified_premises)
            g.open_questions.add(q.evidence_gap)
            g.alternatives.update(q.unassessed_alternatives)

    for q in review.policy.questions:
        g = groups[(q.occurrence_id,)]
        g.question_ids.add(q.id)
        g.labels.add(q.kind)
        g.signal_ids.update(q.signal_ids)
        g.open_questions.update(q.unverified_premises)
        g.open_questions.add(q.evidence_gap)
        g.alternatives.update(q.unassessed_alternatives)

    inv = review.inventory
    for obs in inv.application.graph.context.observations:
        if obs.kind == "structural":
            g = groups[obs.occurrence_ids]
            g.structural_ids.add(obs.id)
            g.labels.add("structural_observation")
            g.open_questions.add("resource_and_projection_identity")

    for item in inv.business.observations:
        g = groups[(item.occurrence_id,)]
        g.business_ids.add(item.id)
        g.labels.add("business_data:" + item.category)
        g.open_questions.update(item.questions)

    for item in inv.effects.evaluations:
        members = (item.operation_id,)
        if item.outcome != "abstained":
            members += (item.before_id, item.after_id)
        g = groups[tuple(sorted(members))]
        g.effect_ids.add(item.id)
        g.labels.add("state_observation:" + item.outcome)
        g.open_questions.update(item.questions)

    for link in inv.references.links:
        g = groups[(link.occurrence_id,)]
        g.link_ids.add(link.id)
        g.labels.add("captured_reference")
        g.open_questions.add("endpoint_existence_and_applicable_policy")

    for q in inv.response_identity.questions:
        g = groups[tuple(sorted((q.anchor_occurrence_id, q.target_occurrence_id)))]
        g.contrast_ids.add(q.id)
        g.labels.add("response_contrast:" + q.kind)
        g.open_questions.update(q.unverified_premises)
        g.alternatives.update(q.unassessed_alternatives)

    for q in inv.capabilities.questions:
        g = groups[tuple(sorted((q.anchor_occurrence_id, q.target_occurrence_id)))]
        g.contrast_ids.add(q.id)
        g.labels.add("capability_contrast:" + q.kind)
        g.open_questions.update(q.unverified_premises)
        g.alternatives.update(q.unassessed_alternatives)

    for q in inv.invariants.questions:
        g = groups[tuple(sorted(q.occurrence_ids + q.intervening_ids))]
        g.contrast_ids.add(q.id)
        g.labels.add("business_invariant:" + q.relation)
        if q.intervening_ids:
            g.open_questions.add("intervening_event_influence")
            g.alternatives.add("intervening_read_may_have_side_effects")
        g.open_questions.update(q.unverified_premises)
        g.alternatives.update(q.unassessed_alternatives)

    # Retain exact A1 references, not candidate transitive memberships.
    for ref in inv.application.references.observations:
        g = groups[(ref.occurrence_id,)]
        g.reference_ids.add(ref.id)
        g.labels.add("request_reference")
        g.open_questions.update(
            (
                "assertion_authenticity",
                "identifier_namespace",
                "resource_identity",
                "applicable_policy",
            )
        )

    return tuple(
        CrossEvidenceRow(
            occurrence_ids=refs,
            **{name: tuple(sorted(values)) for name, values in vars(group).items()},
        )
        for refs, group in sorted(groups.items())
    )
