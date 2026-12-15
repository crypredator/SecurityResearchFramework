"""Local guided verification UI. Raw response data is never displayed."""

import tkinter as tk
from tkinter import filedialog, ttk

from .research_views import local_route
from .verification_controller import (
    MAX_CONTEXT,
    VerificationController,
    local_context,
)


class VerificationWorkspace(ttk.Frame):
    def __init__(self, parent, source, **binding):
        super().__init__(parent)
        self.controller = VerificationController(source, **binding)
        self.callback = None
        self.catalog = None
        self.loaded = None
        self.rule = tk.StringVar(master=self)
        self.positions = tk.StringVar(master=self, value="0")
        self.ordinals = tk.StringVar(master=self)
        self.status = tk.StringVar(master=self, value="Preparing rule catalog")
        self.acceptance = tk.StringVar(master=self, value="Context not accepted")
        self.analyst = tk.StringVar(master=self)
        self.rationale = tk.StringVar(master=self)
        self.impact = tk.StringVar(master=self, value="No current impact to assess")
        self.reviewed = tk.BooleanVar(master=self, value=False)
        self.controls = []
        self._building = True
        self._build()
        self._building = False
        for var in (self.rule, self.positions, self.ordinals):
            var.trace_add("write", self._changed)
        self._launch(self.controller.catalog)

    @property
    def busy(self):
        return self.controller.busy

    def _button(self, parent, label, action):
        button = ttk.Button(parent, text=label, command=action)
        button.pack(side="left", padx=3)
        self.controls.append(button)
        return button

    def _build(self):
        ttk.Label(
            self,
            text="Offline conditional review. Accept scope in Review Queue first; "
            "the original HAR must remain available. No automatic confirmation.",
            wraplength=680,
        ).pack(anchor="w")
        form = ttk.Frame(self)
        form.pack(fill="x", pady=6)
        form.columnconfigure(1, weight=1)
        ttk.Label(form, text="Rule").grid(row=0, column=0, sticky="w")
        self.rules = ttk.Combobox(form, textvariable=self.rule, state="readonly")
        self.rules.grid(row=0, column=1, columnspan=3, sticky="ew", padx=4)
        self.controls.append(self.rules)
        for col, label, var in (
            (0, "Exchange positions", self.positions),
            (2, "Member ordinals", self.ordinals),
        ):
            ttk.Label(form, text=label).grid(row=1, column=col, sticky="w")
            widget = ttk.Entry(form, textvariable=var, width=12)
            widget.grid(row=1, column=col + 1, sticky="ew", padx=4)
            self.controls.append(widget)
        self.shape = ttk.Label(
            self, text="Select a matching rule and zero-based positions."
        )
        self.shape.pack(anchor="w")
        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, pady=5)
        exchanges = ttk.Frame(tabs, padding=6)
        context = ttk.Frame(tabs, padding=6)
        evidence = ttk.Frame(tabs, padding=6)
        tabs.add(exchanges, text="Exchanges")
        tabs.add(context, text="Context")
        tabs.add(evidence, text="Conditional Review")
        self.tabs = tabs
        self.evidence_tab = evidence
        self.context_tab = context
        ttk.Label(
            exchanges,
            text="Select one or two exchanges. Local routes may contain private IDs.",
        ).pack(anchor="w")
        table = ttk.Frame(exchanges)
        table.pack(fill="both", expand=True)
        self.exchange_table = ttk.Treeview(
            table,
            columns=("position", "method", "status", "route"),
            show="headings",
            selectmode="extended",
            height=7,
        )
        for name, width in (
            ("position", 65),
            ("method", 75),
            ("status", 65),
            ("route", 400),
        ):
            self.exchange_table.heading(name, text=name.title())
            self.exchange_table.column(name, width=width, stretch=name == "route")
        scroll = ttk.Scrollbar(
            table, orient="vertical", command=self.exchange_table.yview
        )
        self.exchange_table.configure(yscrollcommand=scroll.set)
        self.exchange_table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        actions = ttk.Frame(exchanges)
        actions.pack(fill="x")
        self._button(actions, "Use selected positions", self.choose_positions)
        actions = ttk.Frame(context)
        actions.pack(fill="x")
        self._button(actions, "Prepare draft", self.prepare)
        self._button(actions, "Open JSON", self.open_context)
        self._button(actions, "Accept context", self.accept)
        self._button(actions, "Evaluate", self.evaluate)
        ttk.Label(
            context,
            text="Complete from independent authorized evidence. "
            "Do not enter credential values. Accept only after reviewing the source.",
            wraplength=680,
        ).pack(anchor="w", pady=4)
        editor_frame = ttk.Frame(context)
        editor_frame.pack(fill="both", expand=True)
        self.editor = tk.Text(
            editor_frame,
            height=6,
            wrap="none",
            undo=False,
            background="#253342",
            foreground="#e4edf3",
            insertbackground="#e4edf3",
        )
        editor_scroll = ttk.Scrollbar(
            editor_frame, orient="vertical", command=self.editor.yview
        )
        self.editor.configure(yscrollcommand=editor_scroll.set)
        self.editor.pack(side="left", fill="both", expand=True)
        editor_scroll.pack(side="right", fill="y")
        ttk.Label(
            context,
            text="Read ordinals: resource first, protected member second; "
            "D01 resource only. "
            "Business rules use their declared context fields.",
            wraplength=680,
        ).pack(anchor="w")
        self.editor.bind("<<Modified>>", self._edited)
        ttk.Label(context, textvariable=self.acceptance).pack(anchor="w")
        ttk.Label(
            evidence,
            text="Conditional decision; evidence references and open questions, "
            "not raw values.",
            wraplength=680,
        ).pack(anchor="w")
        detail_frame = ttk.Frame(evidence)
        detail_frame.pack(fill="both", expand=True, pady=4)
        self.detail = tk.Text(
            detail_frame,
            height=6,
            wrap="word",
            state="disabled",
            background="#253342",
            foreground="#e4edf3",
        )
        detail_scroll = ttk.Scrollbar(
            detail_frame, orient="vertical", command=self.detail.yview
        )
        self.detail.configure(yscrollcommand=detail_scroll.set)
        self.detail.pack(side="left", fill="both", expand=True)
        detail_scroll.pack(side="right", fill="y")
        review = ttk.Frame(evidence)
        review.pack(fill="x")
        review.columnconfigure(1, weight=1)
        for row, label, var in (
            (0, "Analyst", self.analyst),
            (1, "Rationale", self.rationale),
        ):
            ttk.Label(review, text=label).grid(row=row, column=0, sticky="w")
            entry = ttk.Entry(review, textvariable=var)
            entry.grid(row=row, column=1, sticky="ew", pady=2)
            self.controls.append(entry)
        ttk.Label(evidence, textvariable=self.impact, wraplength=680).pack(anchor="w")
        check = ttk.Checkbutton(
            evidence,
            text="I reviewed the conditional result. Record my local note only.",
            variable=self.reviewed,
        )
        check.pack(anchor="w")
        self.controls.append(check)
        buttons = ttk.Frame(evidence)
        buttons.pack(fill="x")
        self.confirm_button = self._button(buttons, "Record review note", self.assess)
        self.confirm_button.configure(state="disabled")
        self.copy_button = self._button(buttons, "Copy metadata JSON", self.copy_review)
        self.copy_button.configure(state="disabled")
        ttk.Label(self, textvariable=self.status, wraplength=680).pack(anchor="w")

    def _set_busy(self, busy):
        for widget in self.controls:
            state = (
                "disabled"
                if busy
                else ("readonly" if widget is self.rules else "normal")
            )
            widget.configure(state=state)
        self.editor.configure(state="disabled" if busy else "normal")
        if busy or self.controller.result is None:
            self.copy_button.configure(state="disabled")
        if busy or not self.controller.can_note:
            self.confirm_button.configure(state="disabled")

    def _clear_display(self):
        self.reviewed.set(False)
        self.analyst.set("")
        self.rationale.set("")
        self._render(None)
        self.impact.set("No current impact to assess")
        self.copy_button.configure(state="disabled")
        self.confirm_button.configure(state="disabled")

    def _changed(self, *_):
        if self._building or self.busy:
            return
        self.controller.select(None, (), ())
        self.acceptance.set("Context not accepted")
        self._clear_display()
        option = (
            next((o for o in self.catalog.rules if o.rule == self.rule.get()), None)
            if self.catalog
            else None
        )
        if option:
            self.shape.configure(
                text=f"Shape match: {option.matching_shape}; "
                f"selectable exchanges: {option.selectable_exchanges}; "
                f"required: {option.required_exchanges}; "
                f"member ordinals: {option.required_member_locators}"
            )

    def _edited(self, _event=None):
        if not self.editor.edit_modified():
            return
        self.editor.edit_modified(False)
        if self._building or self.busy:
            return
        self.loaded = None
        self.controller.set_context(None)
        self.acceptance.set("Context not accepted")
        self._clear_display()
        self.status.set("Context edited. Accept and evaluate again.")

    def _write(self, raw):
        self._building = True
        try:
            self.editor.configure(state="normal")
            self.editor.delete("1.0", "end")
            if raw:
                self.editor.insert("1.0", raw.decode("utf-8"))
            self.editor.edit_modified(False)
            self.loaded = (self.editor.get("1.0", "end-1c"), raw)
        finally:
            self._building = False

    def _context_bytes(self):
        count = self.editor.count("1.0", "end-1c", "chars")
        if count and count[0] > MAX_CONTEXT:
            raise ValueError
        value = self.editor.get("1.0", "end-1c")
        if self.loaded is not None and value == self.loaded[0]:
            return self.loaded[1]
        return value.encode("utf-8") if value else None

    @staticmethod
    def _numbers(raw):
        if not raw.strip():
            return ()
        if len(raw) > 24:
            raise ValueError
        parts = raw.split(",")
        if len(parts) > 2 or any(
            not x.strip().isascii() or not x.strip().isdigit() for x in parts
        ):
            raise ValueError
        return tuple(int(x.strip()) for x in parts)

    def _sync(self):
        if self.busy:
            return False
        try:
            previous = self.controller.result
            rule = self.rule.get()
            positions = self._numbers(self.positions.get())
            ordinals = self._numbers(self.ordinals.get())
            self.controller.select(rule, positions, ordinals)
            if not self.controller.set_context(self._context_bytes()):
                raise ValueError
            if self.controller.accepted is None:
                self.acceptance.set("Context not accepted")
            if previous is not None and self.controller.result is None:
                self._clear_display()
                self.status.set("Inputs changed. Evaluate again.")
            return True
        except (ValueError, UnicodeError):
            self.controller.select(None, (), ())
            self.controller.set_context(None)
            self.acceptance.set("Context not accepted")
            self._clear_display()
            self.status.set("Invalid selection or context byte budget.")
            return False

    def _launch(self, action):
        if self.busy:
            return
        if action():
            self._clear_display()
            self._set_busy(True)
            self.status.set("Working locally...")
            self.callback = self.after(40, self._poll)
        else:
            self.status.set("Action unavailable. Review current inputs.")

    def _poll(self):
        self.callback = None
        event = self.controller.poll()
        if event is None and self.busy:
            self.callback = self.after(40, self._poll)
            return
        self._set_busy(False)
        if event is None or not event.ok:
            messages = {
                "original_har_unavailable": "Original HAR unavailable. Reimport.",
                "source_limit": "Original HAR exceeds the 32 MiB replay limit.",
                "source_replay_failed": "Replay failed. Check original HAR.",
                "scope_binding_failed": "Reaccept scope in Review Queue.",
            }
            self.status.set(
                messages.get(
                    event.diagnostic if event else None, "Local verification failed."
                )
            )
            return
        value = event.value
        if event.kind == "catalog":
            self.catalog = value
            self.rules.configure(
                values=tuple(o.rule for o in value.rules if o.matching_shape)
            )
            matching = tuple(o.rule for o in value.rules if o.matching_shape)
            if matching:
                self.rule.set(matching[0])
            if value.status == "ready":
                self._populate_exchanges()
            self.status.set(f"Catalog: {value.diagnostic}")
        elif event.kind == "plan":
            self._write(value.draft_bytes)
            self.controller.set_context(value.draft_bytes)
            self.acceptance.set("Context not accepted")
            self.status.set(value.guidance)
            self._render(None, "Missing fields: " + ", ".join(value.missing_fields))
        else:
            self.status.set(value.disposition)
            self._render(value)
            self.impact.set("Policy and alternatives remain independently unverified.")
            self.tabs.select(self.evidence_tab)

    def _populate_exchanges(self):
        for i, row in enumerate(self.controller.source.exchanges):
            method = "other"
            status = "-"
            route = "(route unavailable)"
            for message in row.messages:
                if message.core.direction == "request":
                    route = local_route(message.url)
                    if message.method in (
                        "GET",
                        "PATCH",
                        "POST",
                        "PUT",
                        "DELETE",
                        "HEAD",
                        "OPTIONS",
                    ):
                        method = message.method
                elif message.core.direction == "response":
                    if type(message.status) is int and 100 <= message.status <= 599:
                        status = str(message.status)
            self.exchange_table.insert(
                "", "end", iid=str(i), values=(i, method, status, route)
            )

    def open_positions(self, positions):
        # Explicit navigation must discard prior context and results, even
        # when the selected exchange is unchanged. The catalog job may
        # still be running in a newly opened, empty workspace.
        if not self.busy:
            self.controller.replace_context(None)
            self._write(None)
            self.ordinals.set("")
            self.acceptance.set("Context not accepted")
            self._clear_display()
        self.positions.set(",".join(map(str, positions)))
        self.tabs.select(self.context_tab)

    def choose_positions(self):
        if self.busy:
            return
        selected = sorted(int(i) for i in self.exchange_table.selection())
        if not 1 <= len(selected) <= 2:
            self.status.set("Select one or two exchange positions.")
            return
        self.positions.set(",".join(str(i) for i in selected))
        self.tabs.select(self.context_tab)

    def prepare(self):
        if self._sync():
            self._clear_display()
            self._write(None)
            self.acceptance.set("Context not accepted")
            self._launch(self.controller.plan)

    def open_context(self):
        if self.busy:
            return
        path = filedialog.askopenfilename(
            parent=self,
            title="Select local context JSON",
            filetypes=[("JSON document", "*.json")],
        )
        if path:
            try:
                raw = local_context(path)
            except ValueError:
                self.status.set("Invalid local context document.")
                return
            self._write(raw)
            self.controller.replace_context(raw)
            self.acceptance.set("Context not accepted")
            self._clear_display()
            self.status.set("Context loaded locally. Review before acceptance.")

    def accept(self):
        if self._sync():
            if self.controller.accept_context():
                self._clear_display()
                self.acceptance.set(
                    "Accepted exact context SHA-256: "
                    + self.controller.accepted.document_digest
                )
                self.status.set("Explicit local acceptance; not source authentication.")
            else:
                self.status.set("No valid context to accept.")

    def evaluate(self):
        if self._sync():
            self._clear_display()
            if not self.controller.scope_ready:
                self.status.set(
                    "Accept scope in Review Queue and import the original local HAR."
                )
                return
            self._launch(self.controller.evaluate)

    def assess(self):
        if self._sync():
            if self.controller.assess(
                self.analyst.get(), self.rationale.get(), self.reviewed.get()
            ):
                self.status.set("Local analyst note recorded; no finding confirmed.")
                self.confirm_button.configure(state="disabled")
                self._render(self.controller.result)
            else:
                self.status.set("Review note unavailable. Check current inputs.")

    def copy_review(self):
        if not self._sync():
            return
        raw = self.controller.review_json()
        if raw is None:
            self.status.set("No current review to copy.")
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(raw)
        except tk.TclError:
            self.status.set("Clipboard unavailable.")
            return
        self.status.set("Metadata copied. Review digests before sharing.")

    def _render(self, value, message="No current conditional review."):
        text = message
        if value is not None:
            reasoning = value.reasoning
            lines = [
                "Rule: " + reasoning.selection.rule_id,
                "Disposition: " + value.disposition,
                "Source replay matched: "
                + str(reasoning.replay.normalized_projection_matched),
                "Scope digest: " + reasoning.acceptance.scope_digest,
                "Confirmation allowed: False",
            ]
            for outcome, review in zip(
                reasoning.outcomes, value.scenarios, strict=True
            ):
                lines.extend(
                    (
                        "",
                        "Context: " + (outcome.submitted_context_digest or "missing"),
                        "Status: " + outcome.status + " | " + outcome.diagnostic,
                        "Action: " + review.action,
                        "HAR evidence IDs:",
                        *outcome.har_evidence_ids,
                        "Context evidence IDs:",
                        *outcome.context_evidence_ids,
                    )
                )
                if outcome.local_evidence:
                    lines.append("Local selectors (may contain private identifiers):")
                    for item in outcome.local_evidence:
                        origin = (
                            "HAR" if item.id in outcome.har_evidence_ids else "Context"
                        )
                        lines.extend(
                            (
                                origin + " | " + item.id,
                                "Occurrence: " + item.occurrence_id,
                                "Selector: " + item.selector,
                                "Representation: " + item.representation,
                                "Transformations: " + ", ".join(item.transformations),
                            )
                        )
            lines.extend(
                (
                    "",
                    "Independently unverified requirements:",
                    *reasoning.independently_unverified_requirements,
                    "",
                    "Unassessed alternatives:",
                    *reasoning.independently_unassessed_alternatives,
                    "",
                    "Remaining gates:",
                    *reasoning.post_readiness_gates,
                )
            )
            if self.controller.note is not None:
                lines.append("Local analyst note recorded (not confirmation).")
                lines.append("Note applies to this evaluated snapshot only.")
            text = "\n".join(lines)
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def close(self):
        self.controller.close()
        if self.callback is not None:
            self.after_cancel(self.callback)
            self.callback = None
        self.loaded = None
