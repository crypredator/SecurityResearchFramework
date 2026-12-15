"""Explicit local scope submission and review-only queue presentation."""

import json
from tkinter import BooleanVar, StringVar, Text, ttk

from srf.knowledge.scope_models import ScopeManifest

from .policy_review_view import policy_review_view

MAX_MANIFEST_CHARS = 256 * 1024


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_scope_key")
        result[key] = value
    return result


def parse_manifest(raw: str) -> ScopeManifest:
    invalid = False
    try:
        if type(raw) is not str or len(raw) > MAX_MANIFEST_CHARS:
            raise ValueError("scope_limit")
        json.loads(raw, object_pairs_hook=_unique_pairs)
        manifest = ScopeManifest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        invalid = True
    if invalid:
        raise ValueError("Invalid local scope manifest.")
    return manifest


def review_rows(session):
    """Project only fixed labels and capture positions; no raw values."""
    queue = session.review_queue
    if queue is None:
        return ()
    positions = {x.occurrence_id: i for i, x in enumerate(session.imported.exchanges)}
    leads = {x.id: x for x in queue.discovery.leads}
    rows = []
    for task in queue.tasks:
        if any(ref not in positions for ref in task.occurrence_ids):
            raise ValueError("invalid_review_reference")
        members = tuple(leads[key] for key in task.lead_ids)
        rows.append(
            (
                ", ".join(
                    str(i)
                    for i in sorted(positions[ref] for ref in task.occurrence_ids)
                ),
                ", ".join(
                    sorted(
                        {
                            x.kind
                            if x.detail == "not_available"
                            else f"{x.kind}: {x.detail}"
                            for x in members
                        }
                    )
                ),
                len(members),
                len(task.open_questions),
                "Truncated" if task.context_truncated else "Not truncated",
                "\n".join(task.open_questions),
            )
        )
    return tuple(rows)


def review_workspace(parent, session, busy, start, open_guided=None):
    if session is None:
        ttk.Label(parent, text="Import local HAR first.").pack(anchor="w")
        return
    if busy:
        ttk.Label(parent, text="Local analysis in progress.").pack(anchor="w")
        return
    if session.imported.status == "failed":
        ttk.Label(parent, text="Import failed. Review unavailable.").pack(anchor="w")
        return
    ttk.Label(
        parent,
        text="Review only. Not findings or verified authorization. "
        "Baseline processes the local capture; scope filters returned references.",
        wraplength=800,
    ).pack(anchor="w")
    ttk.Label(parent, text="Paste your explicitly curated Scope Manifest JSON.").pack(
        anchor="w"
    )
    editor = Text(parent, height=6, width=80, wrap="word")
    editor.pack(fill="x")
    accepted = BooleanVar(master=parent, value=False)
    message = StringVar(master=parent, value="")
    accepted_text = None

    def confirm():
        nonlocal accepted_text
        accepted_text = editor.get("1.0", "end-1c") if accepted.get() else None

    ttk.Checkbutton(
        parent,
        variable=accepted,
        command=confirm,
        text="I reviewed this scope for this import (local declaration only).",
    ).pack(anchor="w")

    def changed(_event):
        nonlocal accepted_text
        if editor.edit_modified():
            accepted.set(False)
            accepted_text = None
            editor.edit_modified(False)

    editor.bind("<<Modified>>", changed)

    def submit():
        if not accepted.get():
            message.set("Explicit scope acceptance required.")
            return
        try:
            raw = editor.get("1.0", "end-1c")
            if raw != accepted_text:
                accepted.set(False)
                message.set("Manifest changed. Review and accept again.")
                return
            manifest = parse_manifest(raw)
        except ValueError:
            message.set("Invalid local scope manifest.")
            return
        accepted.set(False)
        start(manifest)

    ttk.Button(parent, text="Build review queue", command=submit).pack(anchor="w")
    ttk.Label(parent, textvariable=message).pack(anchor="w")
    queue = session.review_queue
    if queue is None:
        return
    report = queue.discovery
    ttk.Label(
        parent,
        text="Last completed review scope: " + report.acceptance.scope_digest,
        wraplength=800,
    ).pack(anchor="w")
    ttk.Label(
        parent,
        text=f"Review tasks: {len(queue.tasks)} | Leads: {len(report.leads)} | "
        f"Incomplete: {report.incomplete} | Omitted leads: {report.omitted_leads} | "
        f"Oversized groups: {report.oversized_groups}",
        wraplength=800,
    ).pack(anchor="w")
    ttk.Label(
        parent, text="Order: local review effort, not severity or confidence."
    ).pack(anchor="w")
    rows = review_rows(session)
    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True)
    columns = ("positions", "categories", "leads", "questions", "context")
    table = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")
    for col, width in zip(columns, (90, 260, 55, 75, 110), strict=True):
        table.heading(col, text=col.title())
        table.column(col, width=width, minwidth=45)
    scroll = ttk.Scrollbar(frame, orient="vertical", command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    table.pack(side="left", fill="both", expand=True)
    scroll.pack(side="right", fill="y")
    for i, row in enumerate(rows):
        table.insert("", "end", iid=str(i), values=row[:5])
    detail = StringVar(master=parent, value="Select a review task for open questions.")
    ttk.Label(parent, textvariable=detail, wraplength=800).pack(anchor="w")

    def selected(_event):
        keys = table.selection()
        if keys:
            detail.set(rows[int(keys[0])][5])

    table.bind("<<TreeviewSelect>>", selected)
    if open_guided is not None:

        def open_task():
            keys = table.selection()
            if keys:
                task = queue.tasks[int(keys[0])]
                positions = {
                    x.occurrence_id: i for i, x in enumerate(session.imported.exchanges)
                }
                open_guided(
                    tuple(sorted(positions[ref] for ref in task.occurrence_ids))
                )

        ttk.Button(parent, text="Review selected exchanges", command=open_task).pack(
            anchor="w"
        )

    policy_review_view(parent, session, open_guided)
