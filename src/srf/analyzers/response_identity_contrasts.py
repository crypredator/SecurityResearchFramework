"""Bounded cross-response assertion contrasts, not authenticated identity."""

from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from srf.core.models import Digest, DomainModel, identity
from srf.knowledge.scope_import import AcceptedScope

from .hypothesis_feature_context import _OPTIONS
from .semantic_object_projection import ObjectPath, SemanticObject, project_object
from .semantic_response import _extract_signals, _json_body
from .workflow_correlation import _origin, _temporal_bounds

MAX_ROWS = 2048
Kind = Literal["object_policy", "tenant_policy"]
Count = Annotated[int, Field(ge=0, le=MAX_ROWS)]
ContextHint = Literal[
    "same_visible_request_metadata", "no_standard_credential_observed"
]


def _question_id(acceptance, anchor, target, kind, anchor_path=(), target_path=()):
    return identity(
        "response-identity-contrast.h11.v1"
        if anchor_path or target_path
        else "response-identity-contrast.h7.v1",
        acceptance.case_digest,
        acceptance.receipt_id,
        acceptance.blob_id,
        acceptance.snapshot_digest,
        acceptance.scope_digest,
        anchor,
        target,
        kind,
        *((str(anchor_path), str(target_path)) if anchor_path or target_path else ()),
    )


class ResponseIdentityQuestion(DomainModel):
    id: Digest
    anchor_occurrence_id: Digest
    anchor_response_id: Digest
    target_occurrence_id: Digest
    target_response_id: Digest
    kind: Kind
    context_hint: ContextHint
    anchor_object_path: ObjectPath = ()
    target_object_path: ObjectPath = ()
    state: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"
    relation: Literal["distinct_typed_assertions"] = "distinct_typed_assertions"
    rule_applicability: Literal["UNKNOWN"] = "UNKNOWN"
    unverified_premises: tuple[
        Literal["principal_like_response_identifies_caller"],
        Literal["same_authenticated_subject"],
        Literal["identifier_namespace"],
        Literal["target_assertion_meaning"],
        Literal["applicable_policy"],
    ] = (
        "principal_like_response_identifies_caller",
        "same_authenticated_subject",
        "identifier_namespace",
        "target_assertion_meaning",
        "applicable_policy",
    )
    unassessed_alternatives: tuple[
        Literal["directory_or_other_subject_projection"],
        Literal["shared_or_delegated_access"],
        Literal["tenant_switch_or_multiple_memberships"],
        Literal["stale_or_cached_response"],
        Literal["unobserved_authentication_context"],
    ] = (
        "directory_or_other_subject_projection",
        "shared_or_delegated_access",
        "tenant_switch_or_multiple_memberships",
        "stale_or_cached_response",
        "unobserved_authentication_context",
    )

    @model_validator(mode="after")
    def consistent(self):
        if (
            self.anchor_occurrence_id == self.target_occurrence_id
            or self.anchor_response_id == self.target_response_id
        ):
            raise ValueError("invalid_contrast_pair")
        return self


class ResponseIdentityReport(DomainModel):
    schema_version: Literal["response-identity-contrast.h11.v1"] = (
        "response-identity-contrast.h11.v1"
    )
    acceptance: AcceptedScope
    scoped_rows: Count
    assessed_rows: Count
    unsupported_rows: Count
    unassessed_rows: Count
    anchor_rows: Count
    ambiguous_contexts: Count
    scope_gap: bool
    questions: Annotated[
        tuple[ResponseIdentityQuestion, ...], Field(max_length=2 * MAX_ROWS)
    ]
    incomplete: bool
    identity_verified: Literal[False] = False
    authorization_verified: Literal[False] = False
    evidence_provenance_verified: Literal[False] = False
    independent_corroboration_verified: Literal[False] = False
    finding_created: Literal[False] = False
    dispatch_enabled: Literal[False] = False

    @field_validator(
        "identity_verified",
        "authorization_verified",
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
        keys = tuple((q.target_occurrence_id, q.kind) for q in self.questions)
        if (
            self.scoped_rows
            != self.assessed_rows + self.unsupported_rows + self.unassessed_rows
            or self.anchor_rows > self.assessed_rows
            or self.ambiguous_contexts > self.anchor_rows
            or keys != tuple(sorted(set(keys)))
            or len({q.target_occurrence_id for q in self.questions})
            > self.assessed_rows - self.anchor_rows
            or len({q.anchor_occurrence_id for q in self.questions}) > self.anchor_rows
            or (self.scope_gap and self.questions)
            or self.incomplete
            != bool(self.scope_gap or self.unassessed_rows or self.ambiguous_contexts)
        ):
            raise ValueError("invalid_contrast_accounting")
        bindings = {}
        object_paths = {}
        targets = {}
        anchor_ids = set()
        for q in self.questions:
            if type(q) is not ResponseIdentityQuestion:
                raise ValueError("invalid_contrast_question")
            q = ResponseIdentityQuestion(**dict(q))
            anchor_ids.add(q.anchor_occurrence_id)
            pair = (
                q.anchor_occurrence_id,
                q.context_hint,
                q.anchor_object_path,
                q.target_object_path,
            )
            if targets.setdefault(q.target_occurrence_id, pair) != pair:
                raise ValueError("invalid_contrast_pair")
            for ref, message in (
                (q.anchor_occurrence_id, q.anchor_response_id),
                (q.target_occurrence_id, q.target_response_id),
            ):
                if bindings.setdefault(ref, message) != message:
                    raise ValueError("invalid_contrast_pair")
            for ref, path in (
                (q.anchor_occurrence_id, q.anchor_object_path),
                (q.target_occurrence_id, q.target_object_path),
            ):
                if object_paths.setdefault(ref, path) != path:
                    raise ValueError("invalid_contrast_pair")
            if q.id != _question_id(
                self.acceptance,
                q.anchor_occurrence_id,
                q.target_occurrence_id,
                q.kind,
                q.anchor_object_path,
                q.target_object_path,
            ):
                raise ValueError("invalid_contrast_id")
        if anchor_ids & targets.keys() or len(set(bindings.values())) != len(bindings):
            raise ValueError("invalid_contrast_pair")
        return self


def _identifier(value):
    # No coercion, normalization, bool-as-int or arbitrarily long identifiers.
    if (
        type(value) is str
        and 0 < len(value) <= 128
        and value.strip() == value
        and all(c.isprintable() for c in value)
    ):
        return "string", value
    if type(value) is int and -(2**63) <= value < 2**63:
        return "integer", value
    return None


def _context(request):
    origin = _origin(request.url, 8192)
    if origin is None or len(request.headers) + len(request.cookies) > 128:
        return None
    headers = tuple((h.name.lower(), h.value) for h in request.headers)
    cookies = tuple((c.name, c.value, c.domain, c.path) for c in request.cookies)
    # Exact visible request metadata only. Local transient values never retained
    # or hashed into portable IDs. Unknown credential mechanisms remain possible.
    if (
        sum(len(n) + len(v) for n, v in headers)
        + sum(sum(len(x or "") for x in c) for c in cookies)
        > 16384
    ):
        return None
    standard = bool(
        cookies
        or any(
            n in ("authorization", "cookie", "proxy-authorization") for n, _ in headers
        )
    )
    return (origin, headers, cookies), (
        "same_visible_request_metadata"
        if standard
        else "no_standard_credential_observed"
    )


@dataclass(frozen=True, repr=False)
class _ResponseFrame:
    ref: str
    message: str
    key: tuple
    hint: ContextHint
    bounds: tuple
    root: dict
    semantic: SemanticObject | None = None
    object_path: ObjectPath = ()


@dataclass(frozen=True, repr=False)
class _ResponseFrames:
    acceptance: AcceptedScope
    scoped_rows: int
    assessed: int
    unsupported: int
    unassessed: int
    scope_gap: bool
    frames: tuple[_ResponseFrame, ...]


def _prepare_response_frames(source, scope, base):
    """Private transient bounded JSON frames shared by contrast projections."""
    acceptance = scope.acceptance
    if acceptance != base.context.acceptance:
        raise ValueError("invalid_contrast_binding")
    decisions = {
        d.occurrence_id: d for d in scope.exchanges if d.request.status == "IN_SCOPE"
    }
    exchanges = {e.occurrence_id: e for e in source.exchanges}
    rows = {r.transport.occurrence_id: r.transport for r in base.context.rows}
    if set(decisions) != set(rows) or len(exchanges) != len(source.exchanges):
        raise ValueError("invalid_contrast_scope")
    frames = []
    assessed = unsupported = unassessed = 0
    remaining = _OPTIONS.max_total_json_bytes
    for ref, row in sorted(rows.items()):
        exchange = exchanges[ref]
        req = tuple(m for m in exchange.messages if m.core.direction == "request")
        resp = tuple(m for m in exchange.messages if m.core.direction == "response")
        if (
            len(req) != 1
            or len(resp) > 1
            or req[0].core.id != row.request_message_id
            or decisions[ref].request_message_id != row.request_message_id
            or (resp[0].core.id if resp else None) != row.response_message_id
        ):
            raise ValueError("invalid_contrast_source")
        if not resp or row.response_status is None:
            unassessed += 1
            continue
        if row.method != "GET" or row.response_status != 200 or row.redirect_observed:
            unsupported += 1
            continue
        context = _context(req[0])
        bounds = _temporal_bounds(exchange)
        if (
            row.representation != "available"
            or context is None
            or bounds is None
            or req[0].method != "GET"
            or resp[0].status != 200
        ):
            unassessed += 1
            continue
        root, parsed, used = _json_body(resp[0], _OPTIONS, remaining)
        remaining = max(0, remaining - used)
        if parsed != "parsed":
            unassessed += 1
            continue
        assessed += 1
        if type(root) is not dict:
            continue

        # Reuse the native semantic response interpretation, including
        # ambiguous flags. HTTP 200 with a negative application signal
        # is not an eligible contrast representation.
        def eligible(obj):
            _, status, _, _, limited = _extract_signals(
                obj,
                resp[0],
                row.response_message_id,
                ref,
                resp[0].selector,
                _OPTIONS,
                _OPTIONS.max_signals_per_response,
            )
            return not limited and status not in (
                "unknown",
                "conflicting_signals",
                "explicit_failure_signal",
            )

        if not eligible(root):
            continue
        semantic = project_object(root, lambda obj: obj is root or eligible(obj))
        key, hint = context
        frames.append(
            _ResponseFrame(
                ref,
                row.response_message_id,
                key,
                hint,
                bounds,
                root,
                semantic,
            )
        )
    return _ResponseFrames(
        acceptance,
        len(rows),
        assessed,
        unsupported,
        unassessed,
        not scope.import_complete or not scope.all_observed_requests_match,
        tuple(frames),
    )


def _project_response_identity(source, scope, base):
    return _identity_from_frames(_prepare_response_frames(source, scope, base))


def _semantic_frames(prepared):
    # H9 still consumes the original captured roots, not projected objects.
    return tuple(
        replace(f, root=f.semantic.root, object_path=f.semantic.path)
        for f in prepared.frames
        if f.semantic is not None
    )


def _identity_from_frames(prepared):
    acceptance = prepared.acceptance
    anchors, targets = defaultdict(list), defaultdict(list)
    anchor_count = 0
    for frame in _semantic_frames(prepared):
        ref, message, key, hint, bounds, root = (
            frame.ref,
            frame.message,
            frame.key,
            frame.hint,
            frame.bounds,
            frame.root,
        )
        # A principal-like shape is not proof of self-identification.
        # Ambiguous/malformed anchor shapes block this exact context.
        if {"user_id", "tenant_id", "role"} <= root.keys() and not (
            {"id", "owner_id"} & root.keys()
        ):
            anchor_count += 1
            subject, tenant, role = (
                _identifier(root[k]) for k in ("user_id", "tenant_id", "role")
            )
            values = (
                (subject, tenant, role)
                if (
                    subject is not None
                    and tenant is not None
                    and role is not None
                    and role[0] == "string"
                )
                else None
            )
            anchors[key].append((values, bounds[1], ref, message, frame.object_path))
        elif "user_id" not in root and "role" not in root:
            owner = (
                _identifier(root.get("owner_id"))
                if _identifier(root.get("id"))
                else None
            )
            tenant = _identifier(root.get("tenant_id"))
            if owner is not None or tenant is not None:
                targets[key].append(
                    (owner, tenant, bounds[0], ref, message, hint, frame.object_path)
                )

    scope_gap = prepared.scope_gap
    questions = []
    ambiguous = 0
    for key, candidates in anchors.items():
        values = {a[0] for a in candidates}
        if len(values) != 1 or None in values:
            ambiguous += 1
            continue
        if scope_gap:
            continue
        # Earliest completed equivalent assertion; no all-pairs expansion.
        claims, end, anchor, anchor_message, anchor_path = min(
            candidates, key=lambda a: (a[1], a[2])
        )
        for (
            owner,
            tenant,
            start,
            target,
            target_message,
            hint,
            target_path,
        ) in targets.get(key, ()):
            if end >= start:
                continue
            for kind, a, b in (
                ("object_policy", claims[0], owner),
                ("tenant_policy", claims[1], tenant),
            ):
                if b is None or a[0] != b[0] or a == b:
                    continue
                questions.append(
                    ResponseIdentityQuestion(
                        id=_question_id(
                            acceptance, anchor, target, kind, anchor_path, target_path
                        ),
                        anchor_occurrence_id=anchor,
                        anchor_response_id=anchor_message,
                        target_occurrence_id=target,
                        target_response_id=target_message,
                        kind=kind,
                        context_hint=hint,
                        anchor_object_path=anchor_path,
                        target_object_path=target_path,
                    )
                )
    return ResponseIdentityReport(
        acceptance=acceptance,
        scoped_rows=prepared.scoped_rows,
        assessed_rows=prepared.assessed,
        unsupported_rows=prepared.unsupported,
        unassessed_rows=prepared.unassessed,
        anchor_rows=anchor_count,
        ambiguous_contexts=ambiguous,
        scope_gap=scope_gap,
        questions=tuple(
            sorted(questions, key=lambda q: (q.target_occurrence_id, q.kind))
        ),
        incomplete=bool(scope_gap or prepared.unassessed or ambiguous),
    )
