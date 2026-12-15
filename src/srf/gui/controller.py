"""In-memory session and single background job. No Tk dependencies."""

import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from queue import Empty, SimpleQueue
from stat import FILE_ATTRIBUTE_REPARSE_POINT
from threading import Thread

from srf.analyzers.advanced_pipeline import ResearchAnalysis, analyze_research
from srf.analyzers.extended_policy_review import ExtendedPolicyReview
from srf.analyzers.research_review import ResearchReview, build_research_review
from srf.analyzers.review_queue import ReviewQueue
from srf.analyzers.scoped_inventory_review import ScopedInventoryReview
from srf.cli import _is_network_path
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import (
    MAX_HAR_MIB,
    ImportLimits,
    ImportOptions,
    ImportResult,
)
from srf.knowledge.scope_import import AcceptedScope, accept_import_scope
from srf.knowledge.scope_models import ScopeManifest


@dataclass(frozen=True, repr=False)
class Session:
    imported: ImportResult
    research: ResearchAnalysis
    review_queue: ReviewQueue | None = None
    source_path: str | None = None
    scope_manifest: ScopeManifest | None = None
    scope_acceptance: AcceptedScope | None = None
    policy_review: ExtendedPolicyReview | None = None
    inventory_review: ScopedInventoryReview | None = None


@dataclass(frozen=True)
class Event:
    stage: str
    session: Session | None = field(default=None, repr=False)


def _local_file(raw):
    path = Path(raw)
    if not path.is_absolute() or "://" in raw or _is_network_path(path):
        raise ValueError
    if os.name == "nt":
        if len(path.drive) != 2 or ":" in raw[2:] or path.is_reserved():
            raise ValueError
        # Reject junctions and links before descending into their targets.
        for component in (*reversed(path.parents), path):
            try:
                attributes = component.lstat().st_file_attributes
            except OSError:
                raise ValueError from None
            if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError
    if not path.is_file():
        raise ValueError
    return path


def _run(events, raw, case_id, budget, max_entries=ImportLimits().max_entries):
    try:
        if (
            not case_id.strip()
            or not 1 <= int(budget) <= MAX_HAR_MIB
            or type(max_entries) is not int
            or not 1 <= max_entries <= ImportLimits().max_entries
        ):
            raise ValueError
        case = ResearchCase(case=case_id.strip())
        options = ImportOptions(
            source="local HAR", max_bytes=int(budget) << 20, max_entries=max_entries
        )
        path = _local_file(raw)
        with path.open("rb") as stream:
            imported = import_artifact(case, stream, options)
    except Exception:
        events.put(Event("Import failed. Check the local file, case and byte budget."))
        return
    events.put(Event("Analyzing"))
    try:
        session = Session(imported, analyze_research(imported), source_path=str(path))
    except Exception:
        events.put(Event("Analysis failed."))
        return
    events.put(Event("Finished", session))


def _run_review(events, session, manifest):
    try:
        acceptance = accept_import_scope(
            manifest, session.imported, analyst_accepted=True
        )
        review = build_research_review(
            session.imported, manifest=manifest, acceptance=acceptance
        )
        if (
            type(review) is not ResearchReview
            or review.queue.discovery.acceptance != acceptance
            or review.policy.base.context.acceptance != acceptance
        ):
            raise ValueError("invalid_research_review_binding")
        completed = replace(
            session,
            review_queue=review.queue,
            policy_review=review.policy,
            inventory_review=review.inventory,
            scope_manifest=manifest,
            scope_acceptance=acceptance,
        )
    except Exception:
        events.put(Event("Review failed. Check scope and import.", session))
        return
    events.put(Event("Review finished", completed))


class AnalysisController:
    def __init__(self):
        self.session = None
        self._events = None
        self._closed = False

    @property
    def busy(self):
        return self._events is not None

    def start(self, raw, case_id, budget, *, max_entries=ImportLimits().max_entries):
        if self.busy or self._closed:
            return False
        self.session = None
        events = SimpleQueue()
        self._events = events
        try:
            Thread(
                target=_run,
                args=(events, raw, case_id, budget, max_entries),
                daemon=True,
            ).start()
        except RuntimeError:
            events.put(Event("Unable to start analysis."))
        return True

    def start_review(self, manifest, *, analyst_accepted):
        if (
            self.busy
            or self._closed
            or self.session is None
            or type(manifest) is not ScopeManifest
            or analyst_accepted is not True
            or self.session.imported.status == "failed"
        ):
            return False
        # A replacement attempt invalidates the previous queue, even on failure.
        self.session = replace(
            self.session,
            review_queue=None,
            scope_manifest=None,
            scope_acceptance=None,
            policy_review=None,
            inventory_review=None,
        )
        events = SimpleQueue()
        self._events = events
        try:
            Thread(
                target=_run_review, args=(events, self.session, manifest), daemon=True
            ).start()
        except RuntimeError:
            events.put(Event("Review failed. Unable to start.", self.session))
        return True

    def poll(self):
        if self._events is None:
            return None
        try:
            event = self._events.get_nowait()
        except Empty:
            return None
        if event.stage != "Analyzing":
            self.session = event.session
            self._events = None
        return event

    def close(self):
        self._closed = True
        self._events = None
        self.session = None
