"""Single-job, local verification workspace state, without Tk dependencies."""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from queue import Empty, SimpleQueue
from threading import Thread

from srf.engines import (
    AcceptedContext,
    AssessmentInput,
    ConflictAssessment,
    IdempotencyAssessment,
    RelationshipAssessment,
    assess_guided,
    evaluate_guided,
    list_verification_options,
    prepare_verification,
)

from .controller import _local_file

MAX_CONTEXT = 16384
_ASSESSMENTS = {
    "I01.owner-only-read.v1": (AssessmentInput, "disclosure_of_bound_protected_state"),
    "I02.privileged-read.v1": (AssessmentInput, "disclosure_of_bound_protected_state"),
    "I03.protected-field-read.v1": (
        AssessmentInput,
        "disclosure_of_bound_protected_state",
    ),
    "D01.restricted-credential-read.v1": (
        AssessmentInput,
        "disclosure_of_attested_restricted_credential",
    ),
    "business.required-relationship.v1": (
        RelationshipAssessment,
        "violation_of_attested_security_projection",
    ),
    "business.idempotency-records.v1": (
        IdempotencyAssessment,
        "violation_of_attested_one_effect_policy",
    ),
    "business.exclusive-projection.v1": (
        ConflictAssessment,
        "violation_of_attested_exclusive_projection_policy",
    ),
}


@dataclass(frozen=True)
class VerificationEvent:
    kind: str
    value: object = field(default=None, repr=False)
    ok: bool = True


def local_context(path):
    """Read only a bounded local UTF-8 document; retain original bytes."""
    try:
        with _local_file(path).open("rb") as stream:
            raw = stream.read(MAX_CONTEXT + 1)
        if not 0 < len(raw) <= MAX_CONTEXT or bytes(1) in raw:
            raise ValueError
        raw.decode("utf-8")
        return raw
    except (OSError, ValueError, UnicodeError, TypeError):
        raise ValueError("Invalid local context document.") from None


def _worker(queue, kind, source, kwargs):
    try:
        if kind == "catalog":
            value = list_verification_options(source)
        elif kind == "plan":
            value = prepare_verification(source, **kwargs)
        elif kind == "evaluate":
            value = evaluate_guided(source, **kwargs)
        elif kind == "assess":
            value = assess_guided(source, **kwargs)
        else:
            raise ValueError
        queue.put(VerificationEvent(kind, value))
    except Exception:
        queue.put(VerificationEvent(kind, ok=False))


class VerificationController:
    """Own accepted bytes and one result. New input invalidates old decisions."""

    def __init__(self, source):
        self.source = source
        self.rule = None
        self.positions = ()
        self.ordinals = ()
        self.raw = None
        self.accepted = None
        self.result = None
        self._events = None
        self._closed = False

    @property
    def busy(self):
        return self._events is not None

    def _invalidate(self):
        self.accepted = None
        self.result = None

    def select(self, rule, positions, ordinals):
        if self.busy or self._closed:
            return False
        selection = (rule, positions, ordinals)
        if selection != (self.rule, self.positions, self.ordinals):
            self.rule, self.positions, self.ordinals = selection
            self._invalidate()
        return True

    def set_context(self, raw):
        if self.busy or self._closed:
            return False
        if raw is not None and (
            type(raw) is not bytes or not 0 < len(raw) <= MAX_CONTEXT or bytes(1) in raw
        ):
            self.raw = None
            self._invalidate()
            return False
        if raw != self.raw:
            self.raw = raw
            self._invalidate()
        return True

    @property
    def impact(self):
        return _ASSESSMENTS[self.rule][1] if self.rule in _ASSESSMENTS else None

    def replace_context(self, raw):
        if self.busy or self._closed:
            return False
        self._invalidate()
        return self.set_context(raw)

    def accept_context(self):
        if self.busy or self._closed or self.raw is None:
            return False
        try:
            self.accepted = AcceptedContext(
                case=self.source.case.case,
                document_digest=hashlib.sha256(self.raw).hexdigest(),
                authority="accepted_fixture_owner",
            )
            self.result = None
        except (ValueError, TypeError, AttributeError):
            self._invalidate()
            return False
        return True

    def _start(self, kind, kwargs):
        if self.busy or self._closed:
            return False
        self.result = None
        queue = SimpleQueue()
        self._events = queue
        try:
            Thread(
                target=_worker, args=(queue, kind, self.source, kwargs), daemon=True
            ).start()
        except RuntimeError:
            queue.put(VerificationEvent(kind, ok=False))
        return True

    def catalog(self):
        return self._start("catalog", {})

    def plan(self):
        if self.busy or self._closed:
            return False
        self.raw = None
        self._invalidate()
        return self._start("plan", dict(rule=self.rule, positions=self.positions))

    def _arguments(self):
        return dict(
            rule=self.rule,
            positions=self.positions,
            member_ordinals=self.ordinals,
            context_bytes=self.raw,
            accepted_context=self.accepted,
        )

    def evaluate(self):
        return self._start("evaluate", self._arguments())

    def assess(self, analyst, rationale, reviewed):
        if (
            self.busy
            or self._closed
            or reviewed is not True
            or self.result is None
            or self.result.status != "evidence_satisfied"
            or self.result.confirmed_count
            or self.accepted is None
            or self.result.rule != self.rule
        ):
            return False
        try:
            model, impact = _ASSESSMENTS[self.rule]
            claim = self.result.case.claims[0]
            doc = json.loads(self.raw)
            assessment = model(
                claim_id=claim.id,
                evidence_ids=claim.evidence_ids,
                analyst=analyst,
                rationale=rationale,
                at=datetime.now(timezone.utc),
                policy_version=doc["policy_version"],
                verified_impact=impact,
                alternatives_reviewed="reviewed_and_excluded",
                decision="confirmed",
            )
        except (ValueError, TypeError, KeyError, AttributeError, IndexError):
            return False
        return self._start("assess", self._arguments() | {"assessment": assessment})

    def poll(self):
        if self._events is None:
            return None
        try:
            event = self._events.get_nowait()
        except Empty:
            return None
        self._events = None
        if event.ok and event.kind in ("evaluate", "assess"):
            self.result = event.value
        return event

    def close(self):
        self._closed = True
        self._events = None
        self.raw = None
        self._invalidate()
        self.source = None
