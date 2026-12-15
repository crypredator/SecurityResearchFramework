import gc
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from srf.integrations.http.models import MAX_HAR_MIB

from .contract_review_window import ContractReviewWindow
from .controller import AnalysisController
from .dependency_review_window import LocalReviewWindow
from .display_profile_store import (
    DisplaySettingsError,
    default_settings_path,
    load_display_profile,
    save_display_profile,
)
from .manual_review_window import ManualReviewWindow
from .profile_preferences import DisplayProfile, profiles_view
from .research_profile_store import (
    SLOTS,
    ImportProfile,
    ResearchProfileError,
    ResearchProfiles,
    load_research_profiles,
    save_research_profiles,
)
from .research_profile_view import research_profiles_view
from .research_views import SECTIONS as RESEARCH_SECTIONS
from .research_views import research_view
from .review_workspace import review_workspace
from .scoped_inventory_view import scoped_inventory_view
from .scrollable_viewport import ScrollableViewport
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
    "Scoped Inventory",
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
    style.configure("Navigation.TButton", padding=(10, 2))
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
    def __init__(
        self,
        root,
        *,
        settings_path: Path | None = None,
        research_settings_path: Path | None = None,
    ):
        self.root = root
        self.controller = AnalysisController()
        self.callback = None
        self.close_callback = None
        self.import_controls = []
        self.review_job = False
        self.workspace = None
        self.manual_review = None
        self.local_material_review = None
        self.local_contract_review = None
        self.settings_path = settings_path
        self.display_profile = DisplayProfile.STANDARD
        settings_error = False
        if settings_path is not None:
            try:
                self.display_profile = load_display_profile(settings_path)
            except DisplaySettingsError:
                settings_error = True
        if (
            research_settings_path is not None
            and research_settings_path == settings_path
        ):
            raise ValueError("Display and research settings must be separate.")
        self.research_settings_path = research_settings_path
        self.research_profiles = ResearchProfiles()
        research_settings_error = False
        if research_settings_path is not None:
            try:
                self.research_profiles = load_research_profiles(research_settings_path)
            except ResearchProfileError:
                research_settings_error = True
        self.path = ""
        self.filename = tk.StringVar(value="No file selected")
        self.case = tk.StringVar(value="local-import")
        self.budget = tk.StringVar(value=str(self.research_profiles.current.budget_mib))
        warnings = []
        if settings_error:
            warnings.append("Cannot load display settings; using Standard.")
        if research_settings_error:
            warnings.append("Cannot load research profiles; using Standard.")
        self.status = tk.StringVar(value=" ".join(warnings) or "Ready")
        root.title("SRF — Security Research Framework")
        root.geometry(self.display_profile.geometry)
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
            ttk.Button(
                nav,
                text=name,
                style="Navigation.TButton",
                command=lambda n=name: self.show(n),
            ).pack(fill="x", pady=1)
        ttk.Button(
            nav,
            text="Manual Report Ratings",
            style="Navigation.TButton",
            command=self.open_manual_review,
        ).pack(fill="x", pady=(8, 1))
        ttk.Button(
            nav,
            text="Local Material Review",
            style="Navigation.TButton",
            command=self.open_local_material_review,
        ).pack(fill="x", pady=1)
        ttk.Button(
            nav,
            text="Local Contract Review",
            style="Navigation.TButton",
            command=self.open_local_contract_review,
        ).pack(fill="x", pady=1)
        self.viewport = ScrollableViewport(root, padding=16)
        self.viewport.grid(row=1, column=1, sticky="nsew")
        self.body = self.viewport.body
        bar = ttk.Frame(root, padding=8)
        bar.grid(row=2, column=0, columnspan=2, sticky="ew")
        ttk.Label(bar, textvariable=self.status).pack(side="left")
        self.progress = ttk.Progressbar(bar, mode="indeterminate")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.show("Dashboard")

    def open_manual_review(self):
        if self.manual_review is not None and self.manual_review.root.winfo_exists():
            self.manual_review.root.deiconify()
            self.manual_review.root.lift()
            return
        self.manual_review = ManualReviewWindow(tk.Toplevel(self.root))

    def open_local_material_review(self):
        window = self.local_material_review
        if window is not None and window.root.winfo_exists():
            window.root.deiconify()
            window.root.lift()
            return
        self.local_material_review = LocalReviewWindow(tk.Toplevel(self.root))

    def open_local_contract_review(self):
        window = self.local_contract_review
        if window is not None and window.root.winfo_exists():
            window.root.deiconify()
            window.root.lift()
            return
        self.local_contract_review = ContractReviewWindow(tk.Toplevel(self.root))

    def apply_display_profile(self, profile: DisplayProfile) -> None:
        if type(profile) is not DisplayProfile:
            raise ValueError("Unsupported display profile.")
        if self.settings_path is not None:
            save_display_profile(self.settings_path, profile)
        self.root.geometry(profile.geometry)
        self.display_profile = profile

    def apply_research_profile(self, index: int, profile: ImportProfile) -> None:
        if self.controller.busy or (self.workspace is not None and self.workspace.busy):
            raise RuntimeError("Analysis in progress.")
        updated = self.research_profiles.apply(index, profile)
        if self.research_settings_path is not None:
            save_research_profiles(self.research_settings_path, updated)
        self.research_profiles = updated
        self.budget.set(str(updated.current.budget_mib))

    def _clear_body(self, section):
        self.section = section
        self.import_controls = []
        for child in self.body.winfo_children():
            if child is self.workspace:
                child.pack_forget()
            else:
                child.destroy()
        self.viewport.reset()
        # Tk-owned callbacks and variables must be collected on the UI thread.
        gc.collect()
        ttk.Label(self.body, text=section, style="Title.TLabel").pack(
            anchor="w", pady=(0, 12)
        )

    def show(self, section):
        if self.controller.busy or (self.workspace is not None and self.workspace.busy):
            return
        self._clear_body(section)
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
        elif section == "Scoped Inventory":
            scoped_inventory_view(
                self.body,
                self.controller.session,
                self.controller.busy,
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
        elif section == "Profiles":
            profiles_view(
                self.body,
                self.display_profile,
                self.apply_display_profile,
                persistent=self.settings_path is not None,
            )
            research_profiles_view(
                self.body,
                self.research_profiles,
                self.apply_research_profile,
                persistent=self.research_settings_path is not None,
                busy=self.controller.busy,
            )
        elif section in RESEARCH_SECTIONS:
            research_view(self.body, self.controller.session, section, self.open_guided)
        else:
            ttk.Label(self.body, text="Not implemented").pack(anchor="w")
        self.viewport.refresh()

    def open_guided(self, positions):
        if self.controller.busy or (self.workspace is not None and self.workspace.busy):
            return
        self.show("Findings")
        if self.workspace is not None:
            self.workspace.open_positions(positions)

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
        case_entry = ttk.Entry(form, textvariable=self.case, state=state)
        case_entry.grid(row=1, column=1, sticky="w", padx=12)
        budget_spin = ttk.Spinbox(
            form,
            from_=1,
            to=MAX_HAR_MIB,
            textvariable=self.budget,
            width=6,
            state=state,
        )
        budget_spin.grid(row=2, column=1, sticky="w", padx=12)
        ttk.Label(
            form,
            text=(
                f"Research profile: {SLOTS[self.research_profiles.selected]} | "
                f"Normalized entry limit: {self.research_profiles.current.max_entries}"
            ),
            wraplength=480,
        ).grid(row=3, column=0, columnspan=2, sticky="w")
        analyze = ttk.Button(form, text="Analyze", command=self.start, state=state)
        analyze.grid(row=4, column=0, sticky="w", pady=10)
        self.import_controls = [select, case_entry, budget_spin, analyze]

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
        if self.controller.busy or (self.workspace is not None and self.workspace.busy):
            return
        if self.workspace is not None:
            self.workspace.close()
            self.workspace.destroy()
            self.workspace = None
        # Destroy old Tk widgets and collect their callbacks before the worker starts.
        self.show("Import HAR")
        if self.controller.start(
            self.path,
            self.case.get(),
            self.budget.get(),
            max_entries=self.research_profiles.current.max_entries,
        ):
            for control in self.import_controls:
                control.configure(state="disabled")
            self.status.set("Importing")
            self.progress.pack(side="right")
            self.progress.start()
            self.callback = self.root.after(70, self.poll)

    def start_review(self, manifest):
        if (
            self.controller.busy
            or self.controller.session is None
            or (self.workspace is not None and self.workspace.busy)
        ):
            return
        if self.workspace is not None:
            self.workspace.close()
            self.workspace.destroy()
            self.workspace = None
        self._clear_body("Review Queue")
        ttk.Label(self.body, text="Preparing local review queue.").pack(anchor="w")
        self.viewport.refresh()
        if self.controller.start_review(manifest, analyst_accepted=True):
            self.review_job = True
            self.status.set("Preparing local review queue")
            self.progress.pack(side="right")
            self.progress.start()
            self.callback = self.root.after(70, self.poll)
        else:
            self.show("Review Queue")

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

    def _close_when_idle(self):
        self.close_callback = None
        if self.controller.busy or (self.workspace is not None and self.workspace.busy):
            self.close_callback = self.root.after(70, self._close_when_idle)
            return
        self.close()

    def close(self):
        if self.controller.busy or (self.workspace is not None and self.workspace.busy):
            self.status.set("Waiting for local processing to finish before closing.")
            if self.close_callback is None:
                self.close_callback = self.root.after(70, self._close_when_idle)
            return
        if (
            self.manual_review is not None
            and self.manual_review.root.winfo_exists()
            and not self.manual_review.confirm_discard()
        ):
            return
        if self.close_callback is not None:
            self.root.after_cancel(self.close_callback)
            self.close_callback = None
        if self.workspace is not None:
            self.workspace.close()
        self.controller.close()
        if self.callback is not None:
            self.root.after_cancel(self.callback)
            self.callback = None
        self.progress.stop()
        self.root.destroy()


def main():
    root = tk.Tk()
    path = default_settings_path()
    Application(
        root,
        settings_path=path,
        research_settings_path=path.with_name("research-import.json") if path else None,
    )
    root.mainloop()
