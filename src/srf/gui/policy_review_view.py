"""Metadata-only policy-review rows, including manual review without anchors."""

from collections import defaultdict
from tkinter import StringVar, ttk


def policy_rows(session):
    report = session.policy_review
    if report is None:
        return ()
    base = report.base
    if base.context.acceptance != session.scope_acceptance:
        raise ValueError("invalid_policy_review_binding")
    positions = {e.occurrence_id: i for i, e in enumerate(session.imported.exchanges)}
    if len(positions) != len(session.imported.exchanges):
        raise ValueError("invalid_policy_review_reference")
    evaluations = {e.occurrence_id: e for e in base.evaluations}
    kinds = defaultdict(set)
    for question in report.questions:
        kinds[question.occurrence_id].add(question.kind)
    inventory = session.inventory_review
    if inventory is not None:
        if any(
            c.acceptance != session.scope_acceptance
            for c in (inventory.response_identity, inventory.capabilities)
        ):
            raise ValueError("invalid_contrast_binding")
        for q in (
            *inventory.response_identity.questions,
            *inventory.capabilities.questions,
        ):
            for ref, message in (
                (q.anchor_occurrence_id, q.anchor_response_id),
                (q.target_occurrence_id, q.target_response_id),
            ):
                if ref not in positions:
                    raise ValueError("invalid_contrast_membership")
                responses = tuple(
                    m.core.id
                    for m in session.imported.exchanges[positions[ref]].messages
                    if m.core.direction == "response"
                )
                if responses != (message,):
                    raise ValueError("invalid_contrast_membership")
            kinds[q.target_occurrence_id].add(q.kind)
    rows = []
    for feature in base.context.rows:
        row = feature.transport
        i = positions.get(row.occurrence_id)
        if i is None:
            raise ValueError("invalid_policy_review_reference")
        exchange = session.imported.exchanges[i]
        requests = tuple(m for m in exchange.messages if m.core.direction == "request")
        responses = tuple(
            m for m in exchange.messages if m.core.direction == "response"
        )
        if (
            len(requests) != 1
            or len(responses) > 1
            or requests[0].core.id != row.request_message_id
            or (responses[0].core.id if responses else None) != row.response_message_id
        ):
            raise ValueError("invalid_policy_review_reference")
        if (
            row.method != "GET"
            or row.response_status != 200
            or row.redirect_observed
            or row.representation != "available"
        ):
            continue
        evaluation = evaluations[row.occurrence_id]
        labels = {q.kind for q in evaluation.questions} | kinds[row.occurrence_id]
        rows.append(
            (
                i,
                "GET / 200",
                ", ".join(sorted(labels)) or "Manual review only",
                len(labels),
            )
        )
    return tuple(sorted(rows))


def policy_review_view(parent, session, open_guided):
    report = session.policy_review
    if report is None:
        return
    rows = policy_rows(session)
    count = sum(r[3] for r in rows)
    incomplete = report.incomplete or (
        session.inventory_review is not None and session.inventory_review.incomplete
    )
    ttk.Label(
        parent,
        text=f"Policy questions: {count} | Eligible read exchanges: {len(rows)} "
        f"| Incomplete: {incomplete}",
    ).pack(anchor="w", pady=(8, 0))
    ttk.Label(
        parent,
        text="Object, tenant, function, property and sensitive questions "
        "are review-only. "
        "Response contrasts retain source pairs in Cross-evidence. "
        "Manual rows allow explicit I02/I03 selection; no inferred privilege policy.",
        wraplength=800,
    ).pack(anchor="w")
    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True)
    table = ttk.Treeview(
        frame,
        columns=("position", "transport", "policy"),
        show="headings",
        selectmode="browse",
        height=5,
    )
    for name, width in (("position", 75), ("transport", 105), ("policy", 410)):
        table.heading(name, text=name.title())
        table.column(name, width=width, stretch=name == "policy")
    scroll = ttk.Scrollbar(frame, orient="vertical", command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    table.pack(side="left", fill="both", expand=True)
    scroll.pack(side="right", fill="y")
    for row in rows:
        table.insert("", "end", iid=str(row[0]), values=row[:3])
    detail = StringVar(master=parent, value="Select a scoped read exchange.")
    ttk.Label(parent, textvariable=detail, wraplength=800).pack(anchor="w")

    def selected(_event):
        keys = table.selection()
        if keys:
            detail.set(
                "Choose the compiled rule in Verification; "
                "supply independent policy evidence."
            )

    table.bind("<<TreeviewSelect>>", selected)
    if open_guided is not None:

        def open_selected():
            keys = table.selection()
            if keys:
                open_guided((int(keys[0]),))

        ttk.Button(
            parent, text="Review selected policy exchange", command=open_selected
        ).pack(anchor="w")
