import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from srf.integrations.http.models import DEFAULT_HAR_MIB, MAX_HAR_MIB

from .controller import AnalysisController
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
    style.configure("Title.TLabel", font=("Segoe UI", 19, "bold"))
    style.configure("Value.TLabel", foreground=accent)
    style.configure("Horizontal.TProgressbar", background=accent, troughcolor=surface)


class Application:
    def __init__(self, root):
        self.root = root
        self.controller = AnalysisController()
        self.callback = None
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
        self.section = section
        for child in self.body.winfo_children():
            child.destroy()
        ttk.Label(self.body, text=section, style="Title.TLabel").pack(
            anchor="w", pady=(0, 12)
        )
        if section == "Dashboard":
            dashboard(self.body, self.controller.session)
        elif section == "Import HAR":
            self.import_form()
        else:
            ttk.Label(self.body, text="Not implemented").pack(anchor="w")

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
        if self.controller.start(self.path, self.case.get(), self.budget.get()):
            self.status.set("Importing")
            self.progress.pack(side="right")
            self.progress.start()
            self.show("Import HAR")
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
        if self.controller.session:
            summary = self.controller.session.research.baseline.summary
            self.status.set(
                f"Import: {summary.import_status}     Analysis: {summary.status}"
            )
            self.show("Dashboard")
        else:
            self.show("Import HAR")

    def close(self):
        self.controller.close()
        if self.callback is not None:
            self.root.after_cancel(self.callback)
        self.progress.stop()
        self.root.destroy()


def main():
    root = tk.Tk()
    Application(root)
    root.mainloop()
