"""Metadata-only direct evidence review; no proof or risk aggregation."""

from tkinter import StringVar, ttk

from srf.analyzers.cross_evidence_review import project_cross_evidence
from srf.analyzers.hypothesis_review_order import schedule_hypothesis_review
from srf.analyzers.research_review import ResearchReview


def _bound_review(session):
    queue, policy, inventory = (
        session.review_queue,
        session.policy_review,
        session.inventory_review,
    )
    if queue is None or policy is None or inventory is None:
        return None, {}
    if session.scope_acceptance != queue.discovery.acceptance:
        raise ValueError("invalid_cross_evidence_binding")
    review = ResearchReview(
        queue=queue,
        policy=policy,
        inventory=inventory,
        incomplete=bool(
            queue.discovery.incomplete or policy.incomplete or inventory.incomplete
        ),
    )
    positions = {e.occurrence_id: i for i, e in enumerate(session.imported.exchanges)}
    if len(positions) != len(session.imported.exchanges):
        raise ValueError("invalid_cross_evidence_source")
    for item in policy.base.context.rows:
        row = item.transport
        i = positions.get(row.occurrence_id)
        if i is None:
            raise ValueError("invalid_cross_evidence_source")
        messages = session.imported.exchanges[i].messages
        requests = tuple(m.core.id for m in messages if m.core.direction == "request")
        responses = tuple(m.core.id for m in messages if m.core.direction == "response")
        if requests != (row.request_message_id,) or responses != (
            () if row.response_message_id is None else (row.response_message_id,)
        ):
            raise ValueError("invalid_cross_evidence_source")
    return review, positions


def cross_evidence_rows(session):
    review, positions = _bound_review(session)
    if review is None:
        return ()
    return tuple(
        sorted(
            (
                (tuple(sorted(positions[r] for r in row.occurrence_ids)), row)
                for row in project_cross_evidence(review)
            ),
            key=lambda pair: pair[0],
        )
    )


def scheduled_rows(session):
    review, positions = _bound_review(session)
    if review is None:
        return ()
    return tuple(
        (
            tuple(sorted(positions[r] for r in item.group.occurrence_ids)),
            item,
            tuple(
                (
                    w.relation
                    + (
                        " [intervening positions: "
                        + ", ".join(str(positions[r]) for r in w.intervening_ids)
                        + "; influence unverified]"
                        if w.intervening_ids
                        else ""
                    ),
                    tuple(positions[r] for r in w.occurrence_ids),
                    positions[w.target_occurrence_id],
                )
                for w in item.windows
            ),
        )
        for item in schedule_hypothesis_review(review)
    )


def cross_evidence_tab(tabs, session, open_guided):
    rows = scheduled_rows(session)
    frame = ttk.Frame(tabs, padding=6)
    tabs.add(frame, text="Cross-evidence")
    ttk.Label(
        frame,
        text=f"Direct review groups: {len(rows)} | "
        "Scope and capture gaps remain unresolved.",
    ).pack(anchor="w")
    ttk.Label(
        frame,
        text="Exact source groups only. Shared signal IDs counted once "
        "within each group, not independent evidence. "
        "Review order is not risk or confidence.",
        wraplength=800,
    ).pack(anchor="w")
    body = ttk.Frame(frame)
    body.pack(fill="both", expand=True)
    table = ttk.Treeview(
        body,
        columns=(
            "Positions",
            "Review priority",
            "Review topics",
            "Questions",
            "Signals",
        ),
        show="headings",
        selectmode="browse",
        height=7,
    )
    for col, width in (
        ("Positions", 100),
        ("Review priority", 160),
        ("Review topics", 300),
        ("Questions", 90),
        ("Signals", 80),
    ):
        table.heading(col, text=col)
        table.column(col, width=width)
    scroll = ttk.Scrollbar(body, orient="vertical", command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    table.pack(side="left", fill="both", expand=True)
    scroll.pack(side="right", fill="y")
    for i, (positions, item, _) in enumerate(rows):
        row = item.group
        table.insert(
            "",
            "end",
            iid=str(i),
            values=(
                ", ".join(map(str, positions)),
                item.tier,
                ", ".join(row.labels),
                len(row.open_questions),
                len(row.signal_ids),
            ),
        )
    detail = StringVar(master=frame, value="Select a direct review group.")
    ttk.Label(frame, textvariable=detail, wraplength=800).pack(anchor="w")

    def selected(_event=None):
        keys = table.selection()
        if keys:
            positions, item, windows = rows[int(keys[0])]
            row = item.group
            detail.set(
                "Review priority: "
                + item.tier
                + "\nNew target/kind topics: "
                + str(len(item.new_topics))
                + "; related topics: "
                + str(len(item.repeated_topics))
                + "\n"
                + "\n".join(
                    f"{relation}: {' -> '.join(map(str, members))} (target {target})"
                    for relation, members, target in windows
                )
                + "\nUnresolved: "
                + ", ".join(row.open_questions)
                + "\nAlternatives (not assessed): "
                + (", ".join(row.alternatives) or "Not enumerated")
                + "\nIndependent corroboration and provenance not verified."
                + (
                    "\nUse observed requests or state observations for manual "
                    "selection; preserve the full evidence group."
                    if len(positions) > 2
                    else ""
                )
            )

    table.bind("<<TreeviewSelect>>", selected)

    def review_selected():
        keys = table.selection()
        if not keys:
            return
        positions, _, _ = rows[int(keys[0])]
        if len(positions) > 2:
            selected()
            return
        open_guided(positions)

    ttk.Button(frame, text="Review selected group", command=review_selected).pack(
        anchor="w"
    )
