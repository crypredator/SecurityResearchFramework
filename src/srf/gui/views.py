from tkinter import ttk

METRICS = (
    ("HTTP Exchanges", "exchanges"),
    ("Endpoints", "endpoints"),
    ("Operations", "operations"),
    ("Parameter occurrences", "parameter_occurrences"),
    ("Assessed Responses", "assessed_responses"),
    ("Identity Signals", "identity_signals"),
    ("Sensitive Evidence", "sensitive_evidence"),
    ("Business Events", "events"),
    ("Resource Candidates", "resources"),
    ("Workflow Candidates", "workflow_candidates"),
)
CATEGORIES = (
    ("Credentials", "credential_evidence"),
    ("Personal data", "personal_data_evidence"),
    ("Financial data", "financial_data_evidence"),
    ("Cryptographic material", "cryptographic_material_evidence"),
)


def _table(parent, title, rows, column, row):
    box = ttk.LabelFrame(parent, text=title, padding=10)
    box.grid(row=row, column=column, sticky="new", padx=5, pady=5)
    box.columnconfigure(0, weight=1)
    for index, (label, value) in enumerate(rows):
        ttk.Label(box, text=label).grid(row=index, column=0, sticky="w", pady=2)
        ttk.Label(box, text=value, style="Value.TLabel").grid(
            row=index, column=1, sticky="e", padx=(8, 0)
        )


def dashboard(parent, session):
    if session is None:
        ttk.Label(
            parent, text="Select a local HAR in Import HAR to view results."
        ).pack(anchor="w")
        return
    summary = session.research.baseline.summary
    ttk.Label(
        parent, text=f"Import: {summary.import_status}     Baseline: {summary.status}"
    ).pack(anchor="w", pady=(0, 10))
    panel = ttk.Frame(parent)
    panel.pack(fill="x")
    panel.columnconfigure((0, 1), weight=1)
    counts = {m.name: m.count for stage in summary.stages for m in stage.metrics}
    counts["exchanges"] = summary.exchanges
    statuses = {stage.name: stage.status for stage in summary.stages}
    stages = ("inventory", "semantic", "identity", "sensitive", "business", "workflow")
    _table(
        panel, "Pipeline metrics", [(k, counts.get(v, "—")) for k, v in METRICS], 0, 0
    )
    _table(
        panel,
        "Baseline stages",
        [(s.title(), statuses.get(s, "—")) for s in stages],
        1,
        0,
    )
    _table(
        panel, "Sensitive data", [(k, counts.get(v, "—")) for k, v in CATEGORIES], 0, 1
    )
