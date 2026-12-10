import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from srf.integrations.http.models import DEFAULT_HAR_MIB, MAX_HAR_MIB

from .controller import AnalysisController
from .research_views import SECTIONS as RESEARCH_SECTIONS
from .research_views import research_view
from .review_workspace import review_workspace
from .verification_workspace import VerificationWorkspace
from .views import dashboard

SECTIONS = (
    "Dashboard",
    "Import HAR",
    "Endpoints",
    "Responses",
    "Identity",
    "Sensitive Data",
    "Business Logic",
    "Workflows",
    "Candidates",
    "Review Queue",
    "Findings",
    "Profiles",
)


def _theme(root):
    style = ttk.Style(root)
    style.theme_use("clam")
    bg, surface, ink, accent = "#17212b", "#253342", "#e4edf3", "#78dbce"
    root.configure(background=bg)
    style.configure(".", background=bg, foreground=ink, font=("Segoe UI", 10))
    style.configure("TButton", background=surface, padding=(10, 5))
    style.map("TButton", background=[("active", "#344859")])
    style.configure("TEntry", fieldbackground=surface, foreground=ink)
    style.configure("TSpinbox", fieldbackground=surface, foreground=ink)
    style.configure(
        "Treeview",
        background=surface,
        fieldbackground=surface,
        foreground=ink,
        rowheight=24,
    )
    style.map(
        "Treeview",
        background=[("selected", "#476681")],
        foreground=[("selected", "#ffffff")],
    )
    style.configure("Treeview.Heading", background=bg, foreground=ink)
    style.configure("TNotebook", background=bg)
    style.configure("TNotebook.Tab", background=surface, foreground=ink)
    style.map(
        "TNotebook.Tab",
        background=[("selected", "#344859")],
        foreground=[("selected", "#ffffff")],
    )
    style.configure("TCombobox", fieldbackground=surface, foreground=ink)
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", surface)],
        foreground=[("readonly", ink)],
        selectbackground=[("readonly", surface)],
        selectforeground=[("readonly", ink)],
    )
    root.option_add("*TCombobox*Listbox.background", surface)
    root.option_add("*TCombobox*Listbox.foreground", ink)
    style.configure("Title.TLabel", font=("Segoe UI", 19, "bold"))
    style.configure("Value.TLabel", foreground=accent)
    style.configure("Horizontal.TProgressbar", background=accent, troughcolor=surface)


class Application:
    def __init__(self, root):
        self.root = root
        self.controller = AnalysisController()
        self.callback = None
        self.review_job = False
        self.workspace = None
        self.path = ""
        self.filename = tk.StringVar(value="No file selected")
        self.case = tk.StringVar(value="local-import")
        self.budget = tk.StringVar(value=str(DEFAULT_HAR_MIB))
        self.status = tk.StringVar(value="Ready")
        root.title("SRF — Security Research Framework")
        root.geometry("1280x800")
        root.minsize(960, 640)
        _theme(root)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(1, weight=1)
        ttk.Label(root, text="SRF   /   Security Research Framework", padding=14).grid(
            row=0, column=0, columnspan=2, sticky="ew"
        )
        nav = ttk.Frame(root, padding=8)
        nav.grid(row=1, column=0, sticky="ns")
        for name in SECTIONS:
            ttk.Button(nav, text=name, command=lambda n=name: self.show(n)).pack(
                fill="x", pady=1
            )
        self.body = ttk.Frame(root, padding=16)
        self.body.grid(row=1, column=1, sticky="nsew")
        bar = ttk.Frame(root, padding=8)
        bar.grid(row=2, column=0, columnspan=2, sticky="ew")
        ttk.Label(bar, textvariable=self.status).pack(side="left")
        self.progress = ttk.Progressbar(bar, mode="indeterminate")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.show("Dashboard")

    def show(self, section):
        if self.workspace is not None and self.workspace.busy:
            return
        self.section = section
        for child in self.body.winfo_children():
            if child is self.workspace:
                child.pack_forget()
            else:
                child.destroy()
        ttk.Label(self.body, text=section, style="Title.TLabel").pack(
            anchor="w", pady=(0, 12)
        )
        if section == "Dashboard":
            dashboard(self.body, self.controller.session)
        elif section == "Import HAR":
            self.import_form()
        elif section == "Review Queue":
            review_workspace(
                self.body,
                self.controller.session,
                self.controller.busy,
                self.start_review,
                self.open_guided,
            )
        elif section == "Findings":
            if self.controller.session is None or self.controller.busy:
                ttk.Label(
                    self.body, text="Import a complete local capture first."
                ).pack(anchor="w")
            else:
                if self.workspace is None:
                    self.workspace = VerificationWorkspace(
                        self.body,
                        self.controller.session.imported,
                        source_path=self.controller.session.source_path,
                        manifest=self.controller.session.scope_manifest,
                        acceptance=self.controller.session.scope_acceptance,
                    )
                self.workspace.pack(fill="both", expand=True)
        elif section in RESEARCH_SECTIONS:
            research_view(self.body, self.controller.session, section, self.open_guided)
        else:
            ttk.Label(self.body, text="Not implemented").pack(anchor="w")

    def open_guided(self, positions):
        if self.controller.busy or (self.workspace is not None and self.workspace.busy):
            return
        self.show("Findings")
        if self.workspace is not None:
            self.workspace.positions.set(",".join(map(str, positions)))
            self.workspace.tabs.select(self.workspace.context_tab)

    def import_form(self):
        state = "disabled" if self.controller.busy else "normal"
        form = ttk.Frame(self.body)
        form.pack(anchor="nw", fill="x")
        select = ttk.Button(form, text="Choose HAR…", command=self.choose, state=state)
        select.grid(row=0, column=0, sticky="w")
        ttk.Label(form, textvariable=self.filename, wraplength=480).grid(
            row=0, column=1, sticky="w", padx=12
        )
        for row, label in enumerate(("Research Case", "HAR byte budget (MiB)"), 1):
            ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", pady=10)
        ttk.Entry(form, textvariable=self.case, state=state).grid(
            row=1, column=1, sticky="w", padx=12
        )
        ttk.Spinbox(
            form,
            from_=1,
            to=MAX_HAR_MIB,
            textvariable=self.budget,
            width=6,
            state=state,
        ).grid(row=2, column=1, sticky="w", padx=12)
        ttk.Button(form, text="Analyze", command=self.start, state=state).grid(
            row=3, column=0, sticky="w", pady=10
        )

    def choose(self):
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Select local HAR",
            filetypes=[("HAR archive", "*.har")],
        )
        if path:
            self.path = path
            self.filename.set(Path(path).name)

    def start(self):
        if self.workspace is not None and self.workspace.busy:
            return
        if self.controller.start(self.path, self.case.get(), self.budget.get()):
            if self.workspace is not None:
                self.workspace.close()
                self.workspace.destroy()
                self.workspace = None
            self.status.set("Importing")
            self.progress.pack(side="right")
            self.progress.start()
            self.show("Import HAR")
            self.callback = self.root.after(70, self.poll)

    def start_review(self, manifest):
        if self.workspace is not None and self.workspace.busy:
            return
        if self.controller.start_review(manifest, analyst_accepted=True):
            if self.workspace is not None:
                self.workspace.close()
                self.workspace.destroy()
                self.workspace = None
            self.review_job = True
            self.status.set("Preparing local review queue")
            self.progress.pack(side="right")
            self.progress.start()
            self.show("Review Queue")
            self.callback = self.root.after(70, self.poll)

    def poll(self):
        self.callback = None
        event = self.controller.poll()
        if event:
            self.status.set(event.stage)
        if self.controller.busy:
            self.callback = self.root.after(70, self.poll)
            return
        self.progress.stop()
        self.progress.pack_forget()
        if self.review_job:
            self.review_job = False
            self.show("Review Queue")
            return
        if self.controller.session:
            summary = self.controller.session.research.baseline.summary
            self.status.set(
                f"Import: {summary.import_status}     Analysis: {summary.status}"
            )
            self.show("Dashboard")
        else:
            self.show("Import HAR")

    def close(self):
        if self.workspace is not None:
            self.workspace.close()
        self.controller.close()
        if self.callback is not None:
            self.root.after_cancel(self.callback)
        self.progress.stop()
        self.root.destroy()


def main():
    root = tk.Tk()
    Application(root)
    root.mainloop()
