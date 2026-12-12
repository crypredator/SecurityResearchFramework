"""Standalone, local-only interface for declaration review and HAR field counts."""

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from srf.integrations.dependency_compare_cli import load_selected_snapshot
from srf.integrations.dependency_policy_review import PolicyError, _read_manifest
from srf.integrations.dependency_review_cli import review_dependency_change
from srf.integrations.dependency_snapshot import SnapshotError
from srf.integrations.har_privacy_summary import (
    HarPrivacyError,
    load_selected_har_summary,
)

_INPUTS = (
    ("manifest", "Project manifest", "*.toml"),
    ("before", "Before inventory", "*.json"),
    ("after", "After inventory", "*.json"),
    ("har", "HAR capture", "*.har"),
)


class LocalReviewWindow:
    """Explicit local file selection; no automatic reads, writes or sharing."""

    def __init__(self, root: tk.Tk | tk.Toplevel) -> None:
        self.root = root
        self._paths: dict[str, Path] = {}
        self.selection = {
            key: tk.StringVar(master=root, value="Not selected")
            for key, _, _ in _INPUTS
        }
        self.details = tk.BooleanVar(master=root, value=False)
        self.status = tk.StringVar(master=root, value="Select authorized local files.")
        root.title("SRF - Local material review")
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        frame = ttk.Frame(root, padding=12)
        frame.grid(sticky="nsew")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(4, weight=1)
        dependency = ttk.LabelFrame(frame, text="Dependency change review", padding=8)
        dependency.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        dependency.columnconfigure(1, weight=1)
        for row, (key, label, pattern) in enumerate(_INPUTS[:3]):
            self._file_row(dependency, row, key, label, pattern)
        ttk.Checkbutton(
            dependency,
            text="Show sensitive local details",
            variable=self.details,
            command=self._invalidate,
        ).grid(row=3, column=0, columnspan=2, sticky="w")
        ttk.Button(dependency, text="Compare", command=self.run_dependency).grid(
            row=3, column=2, sticky="e"
        )
        capture = ttk.LabelFrame(frame, text="HAR field presence", padding=8)
        capture.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        capture.columnconfigure(1, weight=1)
        self._file_row(capture, 0, *_INPUTS[3])
        ttk.Button(capture, text="Summarize", command=self.run_har).grid(
            row=1, column=2, sticky="e"
        )
        ttk.Label(
            frame,
            text="Local results only. Not a security verdict or sharing approval.",
            wraplength=560,
        ).grid(row=2, column=0, sticky="w")
        ttk.Label(frame, textvariable=self.status).grid(row=3, column=0, sticky="w")
        output_frame = ttk.Frame(frame)
        output_frame.grid(row=4, column=0, sticky="nsew")
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(0, weight=1)
        self.output = tk.Text(output_frame, width=76, height=17, wrap="word")
        self.output.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(output_frame, command=self.output.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.output.configure(yscrollcommand=scrollbar.set, state="disabled")
        ttk.Button(frame, text="Clear all", command=self.clear).grid(
            row=5, column=0, sticky="e", pady=(8, 0)
        )

    def _file_row(self, parent, row, key, label, pattern) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w")
        ttk.Label(parent, textvariable=self.selection[key]).grid(
            row=row, column=1, sticky="w", padx=8
        )
        ttk.Button(
            parent,
            text="Choose",
            command=lambda: self.choose(key, label, pattern),
        ).grid(row=row, column=2, sticky="e")

    def choose(self, key: str, label: str, pattern: str) -> None:
        try:
            path = filedialog.askopenfilename(
                parent=self.root,
                title=label,
                filetypes=[("Expected file type", pattern), ("All files", "*")],
            )
        except tk.TclError:
            self._invalidate()
            self.status.set("File selection unavailable.")
            return
        if not path:
            return
        self._paths[key] = Path(path)
        self.selection[key].set("Selected")
        self._invalidate()

    def _display(self, text: str) -> None:
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.configure(state="disabled")

    def _invalidate(self) -> None:
        self._display("")
        self.status.set("Select inputs and run review.")

    def clear(self) -> None:
        self._paths.clear()
        for label in self.selection.values():
            label.set("Not selected")
        self.details.set(False)
        self._invalidate()

    def run_dependency(self) -> None:
        self._invalidate()
        if not all(key in self._paths for key in ("manifest", "before", "after")):
            self.status.set("Select all three dependency inputs.")
            return
        try:
            result = review_dependency_change(
                _read_manifest(self._paths["manifest"]),
                load_selected_snapshot(self._paths["before"]),
                load_selected_snapshot(self._paths["after"]),
                details=self.details.get(),
            )
        except (PolicyError, SnapshotError):
            self.status.set("Cannot read or validate dependency inputs.")
            return
        self._display(json.dumps(result, indent=2, sort_keys=True))
        self.status.set("Dependency comparison complete. Declared data only.")

    def run_har(self) -> None:
        self._invalidate()
        if "har" not in self._paths:
            self.status.set("Select a local HAR file.")
            return
        try:
            result = load_selected_har_summary(self._paths["har"])
        except HarPrivacyError:
            self.status.set("Cannot read or validate the HAR input.")
            return
        self._display(json.dumps(result, indent=2, sort_keys=True))
        self.status.set("HAR field summary complete. Not sanitized.")


def main() -> None:
    root = tk.Tk()
    LocalReviewWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
