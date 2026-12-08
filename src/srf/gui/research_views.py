"""Bounded local projections of existing baseline results, not new detectors."""

from dataclasses import dataclass
from itertools import islice
from tkinter import StringVar, ttk
from urllib.parse import urlsplit

LIMIT = 2000
SECTIONS = (
    "Endpoints",
    "Responses",
    "Identity",
    "Sensitive Data",
    "Business Logic",
    "Workflows",
    "Candidates",
)


def _text(value):
    # Local-only display, not an anonymization guarantee. Escape controls.
    return str(value).encode("unicode_escape").decode("ascii")[:240]


def local_route(url):
    try:
        if not isinstance(url, str) or len(url) > 4096:
            return "(route unavailable)"
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return "(route unavailable)"
        if parsed.username is not None or parsed.password is not None:
            return "(userinfo excluded)"
        host = parsed.hostname
        if ":" in host:
            host = "[" + host + "]"
        port = "" if parsed.port is None else ":" + str(parsed.port)
        return _text(parsed.scheme + "://" + host + port + (parsed.path or "/"))
    except (ValueError, TypeError):
        return "(route unavailable)"


@dataclass(frozen=True, repr=False)
class ResearchRow:
    kind: str
    positions: tuple[int, ...]
    detail: str
    source: str
    state: str


@dataclass(frozen=True, repr=False)
class ResearchView:
    rows: tuple[ResearchRow, ...]
    truncated: bool
    unavailable: tuple[str, ...]


def project(session, section):
    """Use only the session's existing native stage results."""
    stages = {s.name: s for s in session.research.baseline.stages}
    native = {
        n: s.native
        for n, s in stages.items()
        if s.status in ("complete", "partial") and s.native is not None
    }
    positions = {e.occurrence_id: i for i, e in enumerate(session.imported.exchanges)}
    rows = []

    def add(kind, refs, detail, stage):
        rows.append(
            ResearchRow(
                kind,
                tuple(sorted(set(refs))),
                _text(detail),
                stage,
                stages[stage].status,
            )
        )

    def pos(occ):
        return (positions[occ],) if occ in positions else ()

    def generate():
        if section == "Endpoints" and (a := native.get("inventory")):
            for endpoint in a.endpoints:
                for op in endpoint.operations:
                    refs = tuple(
                        i
                        for e in op.evidence
                        for occ in e.occurrence_ids
                        for i in pos(occ)
                    )
                    # Inventory's origin/path are local private metadata.
                    route = local_route(endpoint.origin + endpoint.path)
                    status = ", ".join(
                        f"{x.status}:{x.count}" for x in op.response_status_counts
                    )
                    yield (
                        "Endpoint",
                        refs,
                        f"{op.method} {route} | requests={op.request_count}; {status}",
                        "inventory",
                    )
        if section in ("Responses", "Candidates") and (a := native.get("semantic")):
            for r in a.responses:
                if section == "Candidates" and r.application_status not in (
                    "explicit_failure_signal",
                    "conflicting_signals",
                ):
                    continue
                yield (
                    "Response observation",
                    pos(r.occurrence_id),
                    f"HTTP {r.transport.status_code}; {r.application_status}; "
                    f"JSON={r.json_state}; business result unknown",
                    "semantic",
                )
        if section in ("Identity", "Candidates") and (a := native.get("identity")):
            if section == "Identity":
                for s in a.signals:
                    yield (
                        "Identity signal",
                        pos(s.occurrence_id),
                        f"{s.semantic_role}; {s.trust_label}; {s.source_field}",
                        "identity",
                    )
            else:
                signals = {s.id: s for s in a.signals}
                for r in a.candidate_relations:
                    refs = tuple(
                        i
                        for k in r.member_signal_ids
                        if k in signals
                        for i in pos(signals[k].occurrence_id)
                    )
                    yield (
                        "Identity relation candidate",
                        refs,
                        f"{r.relation}; equality only, not ownership",
                        "identity",
                    )
        if section in ("Sensitive Data", "Candidates") and (
            a := native.get("sensitive")
        ):
            for e in a.evidence:
                if section == "Candidates" and e.direction != "response":
                    continue
                yield (
                    "Sensitive pattern evidence",
                    pos(e.occurrence_id),
                    f"{e.direction}; {e.data_class}; {e.sensitive_kind}; "
                    f"confidence={e.confidence}; value [REDACTED]; "
                    "audience policy unknown",
                    "sensitive",
                )
        if section in ("Business Logic", "Candidates") and (
            a := native.get("business")
        ):
            for r in a.resources:
                yield (
                    "Resource identity candidate",
                    pos(r.occurrence_id),
                    f"collection={r.collection}; tenant known={r.tenant_known}; "
                    "ownership not established",
                    "business",
                )
            fields = {f.id: f for f in a.observed}
            for t in a.transitions:
                refs = tuple(
                    i
                    for k in (t.earlier_field, t.later_field)
                    if k in fields
                    for i in pos(fields[k].occurrence_id)
                )
                yield (
                    "Transition candidate",
                    refs,
                    "Exporter interval ordering only; backend state unknown",
                    "business",
                )
        if section in ("Workflows", "Candidates") and (a := native.get("workflow")):
            events = {e.id: e for e in a.events}
            for w in a.workflows:
                refs = tuple(
                    i
                    for k in w.event_ids
                    if k in events
                    for i in pos(events[k].occurrence_id)
                )
                yield (
                    "Workflow candidate",
                    refs,
                    f"members={w.member_count}; {w.temporal_order_status}; "
                    "causality not established",
                    "workflow",
                )
            for w in a.async_operations:
                yield (
                    "Async operation candidate",
                    pos(w.handoff_occurrence_id),
                    f"polling={w.polling_observation}; outcome unknown",
                    "workflow",
                )

    for item in islice(generate(), LIMIT + 1):
        if len(rows) == LIMIT:
            return ResearchView(
                tuple(rows), True, tuple(n for n in stages if n not in native)
            )
        add(*item)
    return ResearchView(tuple(rows), False, tuple(n for n in stages if n not in native))


def research_view(parent, session, section, open_guided):
    if session is None:
        ttk.Label(parent, text="Import local HAR first.").pack(anchor="w")
        return
    view = project(session, section)
    ttk.Label(
        parent,
        text=(
            "Local metadata only. Observations and candidates are not vulnerabilities."
        ),
        wraplength=680,
    ).pack(anchor="w")
    ttk.Label(
        parent,
        text=f"Displayed records: {len(view.rows)}"
        + (" (display cap reached)" if view.truncated else "")
        + "; unavailable stages: "
        + (", ".join(view.unavailable) or "none"),
        wraplength=680,
    ).pack(anchor="w")
    if section == "Endpoints":
        ttk.Label(
            parent,
            text="Local route paths may contain private identifiers. "
            "Query, fragment and userinfo are excluded. Do not share screenshots.",
            wraplength=680,
        ).pack(anchor="w")
    search = StringVar(master=parent)
    ttk.Label(parent, text="Filter displayed records").pack(anchor="w")
    ttk.Entry(parent, textvariable=search).pack(fill="x")
    panel = ttk.Frame(parent)
    panel.pack(fill="both", expand=True, pady=4)
    cols = ("type", "positions", "details", "stage")
    table = ttk.Treeview(panel, columns=cols, show="headings", selectmode="browse")
    for col, width in zip(cols, (150, 100, 370, 100), strict=True):
        table.heading(col, text=col.title())
        table.column(col, width=width, minwidth=60)
    scroll = ttk.Scrollbar(panel, orient="vertical", command=table.yview)
    table.configure(yscrollcommand=scroll.set)
    table.pack(side="left", fill="both", expand=True)
    scroll.pack(side="right", fill="y")
    detail = StringVar(master=parent, value="Select a record for details.")
    ttk.Label(parent, textvariable=detail, wraplength=680).pack(anchor="w")

    def selected():
        ids = table.selection()
        return view.rows[int(ids[0])] if ids else None

    def select(_event=None):
        row = selected()
        if row:
            detail.set(
                f"{row.detail}\nSource: {row.source} ({row.state}); "
                f"capture positions: {', '.join(map(str, row.positions[:30]))}"
            )

    def refresh(*_):
        table.delete(*table.get_children())
        detail.set("Select a record for details.")
        needle = search.get().casefold()[:240]
        for i, row in enumerate(view.rows):
            if needle in (row.kind + " " + row.detail + " " + row.source).casefold():
                refs = ",".join(map(str, row.positions[:6]))
                table.insert(
                    "",
                    "end",
                    iid=str(i),
                    values=(row.kind, refs, row.detail, row.state),
                )

    def guided():
        row = selected()
        if row and len(row.positions) in (1, 2):
            open_guided(row.positions)
        else:
            detail.set("Select a record linked to one or two capture positions.")

    ttk.Button(
        parent, text="Inspect selected exchanges in Findings", command=guided
    ).pack(anchor="w")
    search.trace_add("write", refresh)
    table.bind("<<TreeviewSelect>>", select)
    refresh()
