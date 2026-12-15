"""Deterministic review scheduling, never vulnerability confidence scoring."""

from collections import defaultdict
from dataclasses import dataclass
from typing import Literal

from .cross_evidence_review import CrossEvidenceRow, project_cross_evidence
from .research_review import ResearchReview

Topic = tuple[str, str]
Tier = Literal[
    "specific_source_group",
    "single_exchange_question",
    "related_question",
    "native_review",
    "inventory_only",
]


@dataclass(frozen=True)
class ReviewWindow:
    question_id: str
    relation: str
    occurrence_ids: tuple[str, ...]
    target_occurrence_id: str
    intervening_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScheduledReview:
    group: CrossEvidenceRow
    tier: Tier
    new_topics: tuple[Topic, ...]
    repeated_topics: tuple[Topic, ...]
    windows: tuple[ReviewWindow, ...]


def schedule_hypothesis_review(review: ResearchReview) -> tuple[ScheduledReview, ...]:
    """Specific questions first, then alternate evidence and general inventory.

    Novelty means exact target occurrence and question kind, not unique
    underlying vulnerability. Keep every direct group. No risk weights,
    signal counts, presumed policy truth, or independent evidence votes.
    """
    groups = project_cross_evidence(review)
    topics = defaultdict(set)
    windows = defaultdict(list)

    def bind(members, target, kind, question_id, relation, intervening=()):
        key = tuple(sorted(members + intervening))
        topics[key].add((target, kind))
        if len(members) > 1:
            windows[key].append(
                ReviewWindow(question_id, relation, members, target, intervening)
            )

    for evaluation in review.policy.base.evaluations:
        for q in evaluation.questions:
            bind(
                (evaluation.occurrence_id,),
                evaluation.occurrence_id,
                q.kind,
                q.id,
                "single_exchange_question",
            )
    for q in review.policy.questions:
        bind((q.occurrence_id,), q.occurrence_id, q.kind, q.id, "delivery_question")
    inv = review.inventory
    for q in (*inv.response_identity.questions, *inv.capabilities.questions):
        bind(
            (q.anchor_occurrence_id, q.target_occurrence_id),
            q.target_occurrence_id,
            q.kind,
            q.id,
            q.relation,
        )
    for q in inv.invariants.questions:
        bind(
            q.occurrence_ids,
            q.target_occurrence_id,
            q.kind,
            q.id,
            q.relation,
            q.intervening_ids,
        )

    known = {g.occurrence_ids for g in groups}
    if not topics.keys() <= known:
        raise ValueError("invalid_review_schedule_binding")

    # Exact multi-source relations precede single-exchange questions.
    # Within each class use canonical group IDs, not number of signals
    # or number of unverified premises. Group selection is linear after sort.
    specific = sorted(
        (g for g in groups if topics[g.occurrence_ids]),
        key=lambda g: (not bool(windows[g.occurrence_ids]), g.occurrence_ids),
    )
    covered = set()
    primary, related, remaining = [], [], []
    for group in specific:
        key = group.occurrence_ids
        all_topics = topics[key]
        new = all_topics - covered
        repeated = all_topics & covered
        tier = (
            "related_question"
            if not new
            else "specific_source_group"
            if windows[key]
            else "single_exchange_question"
        )
        item = ScheduledReview(
            group,
            tier,
            tuple(sorted(new)),
            tuple(sorted(repeated)),
            tuple(sorted(windows[key], key=lambda w: w.question_id)),
        )
        (primary if new else related).append(item)
        covered.update(all_topics)
    for group in groups:
        if topics[group.occurrence_ids]:
            continue
        remaining.append(
            ScheduledReview(
                group,
                "native_review" if group.task_ids else "inventory_only",
                (),
                (),
                (),
            )
        )
    remaining.sort(
        key=lambda item: (item.tier != "native_review", item.group.occurrence_ids)
    )
    return tuple(primary + related + remaining)
