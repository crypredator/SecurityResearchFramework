"""Single-job, local verification workspace state, without Tk dependencies."""

import hashlib
from dataclasses import dataclass, field
from queue import Empty, SimpleQueue
from threading import Thread

from srf.engines import (
    AcceptedContext,
    FalsePositiveReview,
    ReasoningScenario,
    ReasoningSelection,
    list_verification_options,
    prepare_verification,
    review_false_positives,
)
from srf.knowledge import RuleRegistry, ScopeError, SourceReplayError
from srf.knowledge.provenance_models import MAX_SOURCE_BYTES
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .controller import _local_file

MAX_CONTEXT = 16384
MAX_NOTE_CHARS = 2048


@dataclass(frozen=True, repr=False)
class AnalystNote:
    result: FalsePositiveReview
    analyst: str
    rationale: str


@dataclass(frozen=True)
class VerificationEvent:
    kind: str
    value: object = field(default=None, repr=False)
    ok: bool = True
    diagnostic: str = "local_verification_failed"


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
            path = kwargs.pop("source_path")
            try:
                with _local_file(path).open("rb") as stream:
                    raw = stream.read(MAX_SOURCE_BYTES + 1)
            except (OSError, ValueError, TypeError):
                queue.put(
                    VerificationEvent(
                        kind, ok=False, diagnostic="original_har_unavailable"
                    )
                )
                return
            if len(raw) > MAX_SOURCE_BYTES:
                queue.put(VerificationEvent(kind, ok=False, diagnostic="source_limit"))
                return
            value = review_false_positives(source, raw=raw, **kwargs)
        else:
            raise ValueError
        queue.put(VerificationEvent(kind, value))
    except SourceReplayError:
        queue.put(VerificationEvent(kind, ok=False, diagnostic="source_replay_failed"))
    except ScopeError:
        queue.put(VerificationEvent(kind, ok=False, diagnostic="scope_binding_failed"))
    except Exception:
        queue.put(VerificationEvent(kind, ok=False))


class VerificationController:
    """Own accepted bytes and one result. New input invalidates old decisions."""

    def __init__(self, source, *, source_path=None, manifest=None, acceptance=None):
        self.source = source
        self.source_path = source_path
        self.manifest = manifest
        self.scope_acceptance = acceptance
        self.rule = None
        self.positions = ()
        self.ordinals = ()
        self.raw = None
        self.accepted = None
        self.result = None
        self.note = None
        self._events = None
        self._closed = False

    @property
    def busy(self):
        return self._events is not None

    def _invalidate(self):
        self.accepted = None
        self.result = None
        self.note = None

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
    def scope_ready(self):
        return (
            type(self.source_path) is str
            and bool(self.source_path)
            and type(self.manifest) is ScopeManifest
            and type(self.scope_acceptance) is AcceptedScope
        )

    @property
    def can_note(self):
        return (
            not self.busy
            and not self._closed
            and type(self.result) is FalsePositiveReview
            and self.result.disposition == "HOLD_CONDITIONAL_SUPPORT"
            and self.result.confirmation_allowed is False
            and self.result.global_suppression_allowed is False
            and self.result.reasoning.acceptance == self.scope_acceptance
            and self.result.reasoning.selection.rule_id == self.rule
            and self.result.reasoning.selection.positions == self.positions
            and self.result.reasoning.selection.member_ordinals == self.ordinals
            and self.accepted is not None
            and self.raw is not None
            and len(self.result.reasoning.outcomes) == 1
            and self.result.reasoning.outcomes[0].submitted_context_digest
            == self.accepted.document_digest
            == hashlib.sha256(self.raw).hexdigest()
            and self.note is None
        )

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
            self.note = None
        except (ValueError, TypeError, AttributeError):
            self._invalidate()
            return False
        return True

    def _start(self, kind, kwargs):
        if self.busy or self._closed:
            return False
        self.result = None
        self.note = None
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

    def evaluate(self):
        if self.busy or self._closed:
            return False
        self.result = None
        self.note = None
        if not self.scope_ready:
            return False
        try:
            record = RuleRegistry().latest(self.rule)
            selection = ReasoningSelection(
                rule_id=self.rule,
                revision=record.descriptor.revision,
                descriptor_digest=record.digest,
                positions=self.positions,
                member_ordinals=self.ordinals,
            )
            scenario = ReasoningScenario(
                context_bytes=self.raw, accepted_context=self.accepted
            )
        except (ValueError, TypeError, AttributeError):
            return False
        return self._start(
            "evaluate",
            dict(
                source_path=self.source_path,
                manifest=self.manifest,
                acceptance=self.scope_acceptance,
                selection=selection,
                scenarios=(scenario,),
            ),
        )

    def assess(self, analyst, rationale, reviewed):
        """Record a local review note; never call a finding confirmation engine."""
        if not self.can_note or reviewed is not True:
            return False
        if any(
            type(x) is not str or not x.strip() or len(x) > MAX_NOTE_CHARS
            for x in (analyst, rationale)
        ):
            return False
        self.note = AnalystNote(self.result, analyst.strip(), rationale.strip())
        return True

    def poll(self):
        if self._events is None:
            return None
        try:
            event = self._events.get_nowait()
        except Empty:
            return None
        self._events = None
        if event.ok and event.kind == "evaluate":
            if type(event.value) is not FalsePositiveReview:
                return VerificationEvent("evaluate", ok=False)
            self.result = event.value
        return event

    def review_json(self):
        """Return metadata only, for an explicit local copy action."""
        if self.busy or self._closed or type(self.result) is not FalsePositiveReview:
            return None
        return self.result.model_dump_json(indent=2)

    def close(self):
        self._closed = True
        self._events = None
        self.raw = None
        self._invalidate()
        self.source = None
        self.source_path = self.manifest = self.scope_acceptance = None
