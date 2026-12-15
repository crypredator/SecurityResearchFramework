"""Local observed inventory and business review, not endpoint guessing."""

from collections import Counter
from tkinter import StringVar, ttk

from .cross_evidence_view import cross_evidence_tab
from .research_views import local_route


def inventory_rows(session):
    report = session.inventory_review
    if report is None:
        return (), (), ()
    app = report.application
    if app.graph.context.acceptance != session.scope_acceptance:
        raise ValueError("invalid_inventory_binding")
    positions = {e.occurrence_id: i for i, e in enumerate(session.imported.exchanges)}
    if len(positions) != len(session.imported.exchanges):
        raise ValueError("invalid_inventory_reference")
    counts = Counter(r.operation_group_id for r in app.rows)
    routes = []
    responses_by_ref = {}
    for row in app.rows:
        i = positions.get(row.occurrence_id)
        if i is None:
            raise ValueError("invalid_inventory_reference")
        exchange = session.imported.exchanges[i]
        requests = tuple(m for m in exchange.messages if m.core.direction == "request")
        if len(requests) != 1 or requests[0].core.id != row.request_message_id:
            raise ValueError("invalid_inventory_reference")
        responses = tuple(
            m for m in exchange.messages if m.core.direction == "response"
        )
        if len(responses) > 1:
            raise ValueError("invalid_inventory_reference")
        response = responses[0] if responses else None
        responses_by_ref[row.occurrence_id] = (
            response.core.id if response is not None else None
        )
        status = response.status if response is not None else None
        routes.append(
            (
                i,
                row.method,
                local_route(requests[0].url),
                counts[row.operation_group_id],
                status if type(status) is int and 100 <= status <= 599 else None,
            )
        )
    if any(
        responses_by_ref.get(r.occurrence_id) != r.response_message_id
        for r in (*report.business.observations, *report.effects.context.rows)
    ):
        raise ValueError("invalid_inventory_reference")
    data = [
        (positions[o.occurrence_id], o.category, len(o.field_ordinals))
        for o in report.business.observations
    ]
    effects = [
        (
            positions[e.operation_id],
            positions[e.before_id] if e.before_id is not None else None,
            positions[e.after_id] if e.after_id is not None else None,
            e.outcome,
            e.reason,
        )
        for e in report.effects.evaluations
    ]
    return tuple(sorted(routes)), tuple(sorted(data)), tuple(sorted(effects))


def scoped_inventory_view(parent, session, busy, open_guided):
    if busy:
        ttk.Label(parent, text="Local analysis in progress.").pack(anchor="w")
        return
    if session is None or session.inventory_review is None:
        ttk.Label(parent, text="Accept scope and build Review Queue first.").pack(
            anchor="w"
        )
        return
    report = session.inventory_review
    routes, data, effects = inventory_rows(session)
    ttk.Label(
        parent,
        text=f"Observed exchanges: {len(routes)} | Exact targets: "
        f"{report.application.target_count} | Exact operations: "
        f"{report.application.operation_count} | Incomplete: {report.incomplete}",
    ).pack(anchor="w")
    ttk.Label(
        parent,
        text="Local captured requests only; undiscovered routes are unknown. "
        "Displayed paths may contain private identifiers. No verified backend effects.",
        wraplength=800,
    ).pack(anchor="w")
    tabs = ttk.Notebook(parent)
    tabs.pack(fill="both", expand=True)
    for title, columns, rows in (
        (
            "Observed requests",
            (
                "Position",
                "Method",
                "Local route",
                "Exact operation count",
                "HTTP status",
            ),
            routes,
        ),
        ("Business data", ("Position", "Category", "Field count"), data),
        (
            "State observations",
            ("Operation", "Before", "After", "Outcome", "Reason"),
            effects,
        ),
    ):
        frame = ttk.Frame(tabs, padding=6)
        tabs.add(frame, text=title)
        body = ttk.Frame(frame)
        body.pack(fill="both", expand=True)
        multi = title == "Observed requests"
        table = ttk.Treeview(
            body,
            columns=columns,
            show="headings",
            selectmode="extended" if multi else "browse",
        )
        for col in columns:
            table.heading(col, text=col)
            table.column(
                col, width=260 if col in ("Local route", "Outcome", "Reason") else 100
            )
        scroll = ttk.Scrollbar(body, orient="vertical", command=table.yview)
        table.configure(yscrollcommand=scroll.set)
        table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        for index, row in enumerate(rows):
            table.insert(
                "",
                "end",
                iid=str(index),
                values=tuple("-" if x is None else x for x in row),
            )
        message = StringVar(
            master=frame, value="Select an observed exchange for manual verification."
        )
        ttk.Label(frame, textvariable=message, wraplength=800).pack(anchor="w")

        def choose(table=table, rows=rows, pair=False, message=message, multi=multi):
            keys = table.selection()
            if not keys:
                return
            if multi:
                if len(keys) > 2:
                    message.set("Select one or two exchanges.")
                    return
                open_guided(tuple(sorted(rows[int(k)][0] for k in keys)))
                return
            row = rows[int(keys[0])]
            if pair and (row[1] is None or row[2] is None):
                message.set(
                    "No resolved snapshot pair; review operation "
                    "or supply more evidence."
                )
                return
            open_guided((row[1], row[2]) if pair else (row[0],))

        ttk.Button(
            frame,
            text="Review selected exchanges" if multi else "Review selected exchange",
            command=choose,
        ).pack(anchor="w")
        if title == "State observations":
            ttk.Button(
                frame,
                text="Review selected snapshot pair",
                command=lambda fn=choose: fn(pair=True),
            ).pack(anchor="w")

    cross_evidence_tab(tabs, session, open_guided)
    _reference_tab(tabs, session, open_guided)


def _reference_tab(tabs, session, open_guided):
    report = session.inventory_review.references
    positions = {e.occurrence_id: i for i, e in enumerate(session.imported.exchanges)}
    frame = ttk.Frame(tabs, padding=6)
    tabs.add(frame, text="Captured references")
    ttk.Label(
        frame,
        text=f"References: {len(report.links)} | Rejected: {report.rejected_links} "
        f"| Omitted: {report.omitted_links} | Incomplete: {report.incomplete}",
    ).pack(anchor="w")
    ttk.Label(
        frame,
        text="Explicit JSON link references only. Not observed exactly does not "
        "establish endpoint existence. Paths may contain private identifiers.",
        wraplength=800,
    ).pack(anchor="w")
    table = ttk.Treeview(
        frame,
        columns=("Source", "Method", "Local route", "Observation"),
        show="headings",
        selectmode="browse",
    )
    for col in ("Source", "Method", "Local route", "Observation"):
        table.heading(col, text=col)
        table.column(col, width=260 if col == "Local route" else 125)
    for i, link in enumerate(report.links):
        position = positions.get(link.occurrence_id)
        if position is None:
            raise ValueError("invalid_reference_source")
        table.insert(
            "",
            "end",
            iid=str(i),
            values=(
                position,
                link.method,
                local_route(link.local_target),
                "Observed exactly" if link.observed_operation_id else "Reference only",
            ),
        )
    table.pack(fill="both", expand=True)

    def review_source():
        selection = table.selection()
        if selection:
            link = report.links[int(selection[0])]
            open_guided((positions[link.occurrence_id],))

    ttk.Button(frame, text="Review source exchange", command=review_source).pack(
        anchor="w"
    )
