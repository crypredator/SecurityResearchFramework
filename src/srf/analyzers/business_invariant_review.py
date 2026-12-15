"""Offline questions about observed repeated effects and transition assertions.

No business policy, execution, or backend effect is inferred as verified.
"""

from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.scope_import import AcceptedScope

from .business_effect_context import _OPTIONS, MAX_ROWS
from .response_identity_contrasts import Count, _context
from .semantic_response import _extract_signals, _json_body

MAX_INTERVENING = 8
MAX_WINDOW = 5 + MAX_INTERVENING

Relation = Literal[
    "repeated_equal_request_observed_increment", "transition_outside_advertised_set"
]


def _question_id(acceptance, members, relation, intervening=()):
    return identity(
        "business-invariant-question.h12.v1"
        if intervening
        else "business-invariant-question.h9.v1",
        acceptance.case_digest,
        acceptance.receipt_id,
        acceptance.blob_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        relation,
        *members,
        *(("intervening", *intervening) if intervening else ()),
    )


class BusinessInvariantQuestion(DomainModel):
    id: Digest
    kind: Literal["business_policy"] = "business_policy"
    relation: Relation
    occurrence_ids: Annotated[tuple[Digest, ...], Field(min_length=3, max_length=5)]
    request_ids: Annotated[tuple[Digest, ...], Field(min_length=3, max_length=5)]
    response_ids: Annotated[tuple[Digest, ...], Field(min_length=3, max_length=5)]
    target_occurrence_id: Digest
    intervening_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_INTERVENING)
    ] = ()
    intervening_request_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_INTERVENING)
    ] = ()
    intervening_response_ids: Annotated[
        tuple[Digest, ...], Field(max_length=MAX_INTERVENING)
    ] = ()
    interference_verified: Literal[False] = False
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"
    rule_applicability: Literal["UNKNOWN"] = "UNKNOWN"
    unverified_premises: tuple[
        Literal["same_authenticated_subject"],
        Literal["resource_identity"],
        Literal["business_policy"],
        Literal["backend_effect_and_causality"],
        Literal["capture_completeness"],
    ] = (
        "same_authenticated_subject",
        "resource_identity",
        "business_policy",
        "backend_effect_and_causality",
        "capture_completeness",
    )
    unassessed_alternatives: tuple[
        Literal["legitimate_repeat_or_transition"],
        Literal["aggregate_or_projection_change"],
        Literal["concurrent_or_unobserved_activity"],
        Literal["stale_cached_or_asynchronous_state"],
        Literal["advertised_policy_not_authoritative"],
    ] = (
        "legitimate_repeat_or_transition",
        "aggregate_or_projection_change",
        "concurrent_or_unobserved_activity",
        "stale_cached_or_asynchronous_state",
        "advertised_policy_not_authoritative",
    )

    @field_validator("interference_verified", mode="before")
    @classmethod
    def exact_false(cls, value):
        if value is not False:
            raise ValueError("invalid_authority_flag")
        return value

    @model_validator(mode="after")
    def consistent(self):
        size = 5 if self.relation == "repeated_equal_request_observed_increment" else 3
        if (
            len(self.occurrence_ids) != size
            or len(set(self.occurrence_ids)) != size
            or len(self.request_ids) != size
            or len(self.response_ids) != size
            or len(set(self.request_ids + self.response_ids)) != 2 * size
            or self.target_occurrence_id != self.occurrence_ids[size - 2]
            or len(self.intervening_ids) != len(set(self.intervening_ids))
            or set(self.intervening_ids) & set(self.occurrence_ids)
            or len(self.intervening_request_ids) != len(self.intervening_ids)
            or len(self.intervening_response_ids) != len(self.intervening_ids)
            or len(
                set(
                    self.request_ids
                    + self.response_ids
                    + self.intervening_request_ids
                    + self.intervening_response_ids
                )
            )
            != 2 * (size + len(self.intervening_ids))
        ):
            raise ValueError("invalid_invariant_membership")
        return self


class BusinessInvariantReport(DomainModel):
    schema_version: Literal["business-invariant-review.h12.v1"] = (
        "business-invariant-review.h12.v1"
    )
    acceptance: AcceptedScope
    scoped_rows: Count
    scope_gap: bool
    order_unavailable: bool
    unassessed_mutations: Count
    unassessed_frames: Count
    questions: Annotated[
        tuple[BusinessInvariantQuestion, ...], Field(max_length=MAX_ROWS)
    ]
    incomplete: bool
    applicability_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    backend_effect_verified: Literal[False] = False
    causality_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    independent_corroboration_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "applicability_verified",
        "authorization_verified",
        "backend_effect_verified",
        "causality_verified",
        "evidence_provenance_verified",
        "independent_corroboration_verified",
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
    def consistent(self):
        keys = tuple((q.target_occurrence_id, q.relation) for q in self.questions)
        if (
            keys != tuple(sorted(set(keys)))
            or self.unassessed_mutations + self.unassessed_frames > self.scoped_rows
            or ((self.scope_gap or self.order_unavailable) and self.questions)
            or self.incomplete
            != bool(
                self.scope_gap
                or self.order_unavailable
                or self.unassessed_mutations
                or self.unassessed_frames
            )
        ):
            raise ValueError("invalid_invariant_accounting")
        bindings = {}
        for q in self.questions:
            q = BusinessInvariantQuestion(**dict(q))
            if q.id != _question_id(
                self.acceptance, q.occurrence_ids, q.relation, q.intervening_ids
            ):
                raise ValueError("invalid_invariant_id")
            for ref, req, resp in zip(
                q.occurrence_ids + q.intervening_ids,
                q.request_ids + q.intervening_request_ids,
                q.response_ids + q.intervening_response_ids,
                strict=True,
            ):
                if bindings.setdefault(ref, (req, resp)) != (req, resp):
                    raise ValueError("invalid_invariant_membership")
        messages = [m for pair in bindings.values() for m in pair]
        if len(bindings) > self.scoped_rows or len(messages) != len(set(messages)):
            raise ValueError("invalid_invariant_membership")
        return self


def _context_key(message):
    result = _context(message)
    if result is None:
        return None
    (origin, headers, cookies), _ = result
    # Compare across GET and JSON mutation. Keep all other captured metadata,
    # including credentials, idempotency keys and custom headers.
    return (
        origin,
        tuple(
            (n, v) for n, v in headers if n not in ("content-type", "content-length")
        ),
        cookies,
    )


def _integer(value):
    return type(value) is int and 0 <= value <= 10**12


def _ledger(root):
    amount, entries, currency = (root.get(k) for k in ("amount", "entries", "currency"))
    if (
        _integer(amount)
        and _integer(entries)
        and type(currency) is str
        and len(currency) == 3
        and currency.isascii()
        and currency.isalpha()
        and currency.isupper()
    ):
        return amount, entries, currency
    return None


def _state(value):
    return (
        type(value) is str
        and 0 < len(value) <= 64
        and value.strip() == value
        and all(c.isprintable() for c in value)
    )


def _transition(before, mutation, after):
    allowed = before.get("allowed_next_states")
    old, new, asked = before.get("state"), after.get("state"), mutation.get("state")
    if (
        type(allowed) is not list
        or len(allowed) > 64
        or not all(_state(v) for v in allowed)
        or len(set(allowed)) != len(allowed)
    ):
        return False
    return (
        _state(old)
        and _state(new)
        and _state(asked)
        and old != new
        and asked == new
        and new not in allowed
    )


def _repeat(snapshots, first, second):
    # Identical exported request bytes, not merely matching field names.
    root, raw, metadata = first
    other, raw2, metadata2 = second
    if raw != raw2 or metadata != metadata2 or root != other:
        return False
    amount = root.get("amount")
    if not _integer(amount) or amount == 0:
        return False
    a, b, c = map(_ledger, snapshots)
    return bool(
        a
        and b
        and c
        and a[2] == b[2] == c[2]
        and b[0] - a[0] == c[0] - b[0] == amount
        and b[1] - a[1] == c[1] - b[1] == 1
        and ("currency" not in root or root["currency"] == a[2])
    )


def _project_business_invariants(source, prepared, effects):
    """Reuse exact target/time metadata and eligible transient GET frames."""
    context = effects.context
    if context.acceptance != prepared.acceptance:
        raise ValueError("invalid_invariant_binding")
    rows = {r.occurrence_id: r for r in context.rows}
    exchanges = {e.occurrence_id: e for e in source.exchanges}
    if len(exchanges) != len(source.exchanges):
        raise ValueError("invalid_invariant_source")
    frames = {f.ref: f for f in prepared.frames}
    gap = bool(
        prepared.scope_gap
        or context.unprojected_exchanges
        or len(rows) != prepared.scoped_rows
    )
    order_unavailable = any(r.exporter_bounds_us is None for r in rows.values())
    ordered = (
        []
        if order_unavailable
        else sorted(
            rows.values(), key=lambda r: (r.exporter_bounds_us, r.occurrence_id)
        )
    )
    order_unavailable |= any(
        a.exporter_bounds_us[1] >= b.exporter_bounds_us[0]
        for a, b in zip(ordered, ordered[1:])
    )
    roots, mutations, keys = {}, {}, {}
    context_reads = set()
    unassessed = 0
    remaining = _OPTIONS.max_total_json_bytes
    for ref, r in sorted(rows.items()):
        exchange = exchanges.get(ref)
        if exchange is None:
            raise ValueError("invalid_invariant_source")
        reqs = tuple(m for m in exchange.messages if m.core.direction == "request")
        resps = tuple(m for m in exchange.messages if m.core.direction == "response")
        if (
            len(reqs) != 1
            or len(resps) > 1
            or reqs[0].core.id != r.request_message_id
            or (resps[0].core.id if resps else None) != r.response_message_id
        ):
            raise ValueError("invalid_invariant_source")
        request = reqs[0]
        if (
            ref in frames
            and request.body.state in ("omitted", "empty")
            and not request.post_data_params
        ):
            f = frames[ref]
            if f.message != r.response_message_id or r.role != "read_snapshot":
                raise ValueError("invalid_invariant_binding")
            roots[ref] = f.root
            if f.semantic is not None:
                context_reads.add(ref)
        key = _context_key(request)
        if key is not None:
            keys[ref] = (request.url, key)
        if r.role != "mutation_response":
            continue
        if (
            r.method not in ("POST", "PATCH", "PUT")
            or r.response_status not in (200, 201)
            or request.method != r.method
            or request.post_data_params
            or not resps
            or resps[0].status != r.response_status
            or key is None
        ):
            unassessed += 1
            continue
        body, parsed, used = _json_body(request, _OPTIONS, remaining)
        remaining = max(0, remaining - used)
        response = resps[0]
        result, parsed_response, used = _json_body(response, _OPTIONS, remaining)
        remaining = max(0, remaining - used)
        if (
            parsed != "parsed"
            or parsed_response != "parsed"
            or type(body) is not dict
            or not body
            or type(result) is not dict
        ):
            unassessed += 1
            continue
        _, status, _, _, limited = _extract_signals(
            result,
            response,
            r.response_message_id,
            ref,
            response.selector,
            _OPTIONS,
            _OPTIONS.max_signals_per_response,
        )
        if limited or status != "explicit_success_flag":
            unassessed += 1
            continue
        raw = request.body.decoded
        if raw is None:
            raw = request.body.text.encode("utf-8")
        mutations[ref] = (body, raw, _context(request)[0])

    questions = []

    def add(window, relation, intervening=()):
        members = tuple(r.occurrence_id for r in window)
        questions.append(
            BusinessInvariantQuestion(
                id=_question_id(
                    context.acceptance,
                    members,
                    relation,
                    tuple(r.occurrence_id for r in intervening),
                ),
                relation=relation,
                occurrence_ids=members,
                request_ids=tuple(r.request_message_id for r in window),
                response_ids=tuple(r.response_message_id for r in window),
                target_occurrence_id=members[-2],
                intervening_ids=tuple(r.occurrence_id for r in intervening),
                intervening_request_ids=tuple(
                    r.request_message_id for r in intervening
                ),
                intervening_response_ids=tuple(
                    r.response_message_id for r in intervening
                ),
            )
        )

    if not gap and not order_unavailable:
        for i, current in enumerate(ordered):
            ref = current.occurrence_id
            if ref not in mutations:
                continue
            target_key = keys[ref]

            # Bounded scan around the target mutation. A distinct-URL
            # observed read can be retained as context, never assumed safe.
            def candidate(size):
                before, after, intervening = [], [], []
                for j, dest, required, step in (
                    (i - 1, before, size - 2, -1),
                    (i + 1, after, 1, 1),
                ):
                    while len(dest) < required:
                        if (
                            not 0 <= j < len(ordered)
                            or len(intervening) > MAX_INTERVENING
                        ):
                            return None
                        r = ordered[j]
                        other = r.occurrence_id
                        if keys.get(other) == target_key:
                            dest.append(r)
                        elif (
                            r.target_group_id != current.target_group_id
                            and other in context_reads
                            and other in keys
                            and keys[other][1] == target_key[1]
                        ):
                            intervening.append((j, r))
                        else:
                            return None
                        j += step
                if len(intervening) > MAX_INTERVENING:
                    return None
                return before[::-1] + [current] + after, tuple(
                    r for _, r in sorted(intervening)
                )

            size = 5 if current.method == "POST" else 3
            found = candidate(size)
            if found is None:
                continue
            window, intervening = found
            refs = tuple(r.occurrence_id for r in window)
            if len({r.target_group_id for r in window}) != 1 or any(
                r not in roots for r in refs[::2]
            ):
                continue
            if size == 3 and current.method in ("PATCH", "PUT"):
                if _transition(roots[refs[0]], mutations[ref][0], roots[refs[2]]):
                    add(window, "transition_outside_advertised_set", intervening)
            elif (
                size == 5
                and window[1].method == "POST"
                and refs[1] in mutations
                and _repeat(
                    [roots[r] for r in refs[::2]], mutations[refs[1]], mutations[ref]
                )
            ):
                add(window, "repeated_equal_request_observed_increment", intervening)
    return BusinessInvariantReport(
        acceptance=context.acceptance,
        scoped_rows=prepared.scoped_rows,
        scope_gap=gap,
        order_unavailable=order_unavailable,
        unassessed_mutations=unassessed,
        unassessed_frames=prepared.unassessed,
        questions=tuple(
            sorted(questions, key=lambda q: (q.target_occurrence_id, q.relation))
        ),
        incomplete=bool(gap or order_unavailable or unassessed or prepared.unassessed),
    )
