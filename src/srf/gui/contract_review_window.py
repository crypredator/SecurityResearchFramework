"""Local-only declaration review in an independent Tk window."""

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from srf.integrations.local_review_packet import (
    build_packet,
    packet_result,
    read_packet_inputs,
)
from srf.integrations.local_review_report import review_report_from_inputs

_INPUTS = (
    ("Python source", "*.py"),
    ("Source contract", "*.json"),
    ("TOML configuration", "*.toml"),
    ("Configuration contract", "*.json"),
)


class ContractReviewWindow:
    """Explicit selection and local review without changing the research case."""

    def __init__(self, root: tk.Tk | tk.Toplevel) -> None:
        self.root = root
        self._paths: dict[int, Path] = {}
        self.selection = [
            tk.StringVar(master=root, value="Not selected") for _ in _INPUTS
        ]
        self.status = tk.StringVar(master=root, value="Select authorized local inputs.")
        root.title("SRF - Local contract review")
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        frame = ttk.Frame(root, padding=12)
        frame.grid(sticky="nsew")
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(7, weight=1)
        for index, (label, pattern) in enumerate(_INPUTS):
            ttk.Label(frame, text=label).grid(row=index, column=0, sticky="w")
            ttk.Label(frame, textvariable=self.selection[index]).grid(
                row=index, column=1, sticky="w", padx=8
            )
            ttk.Button(
                frame,
                text="Choose",
                command=lambda i=index: self.choose(i),
            ).grid(row=index, column=2, sticky="e")
        actions = ttk.Frame(frame)
        actions.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(8, 8))
        ttk.Button(actions, text="Review", command=self.review).pack(side="left")
        ttk.Button(actions, text="Draft report", command=self.report).pack(
            side="left", padx=4
        )
        ttk.Button(actions, text="Clear all", command=self.clear).pack(side="right")
        ttk.Label(
            frame,
            text=(
                "Local declarations only. Reports remain on HOLD pending human "
                "review. Not a runtime or security verdict."
            ),
            wraplength=560,
        ).grid(row=5, column=0, columnspan=3, sticky="w")
        ttk.Label(frame, textvariable=self.status, wraplength=560).grid(
            row=6, column=0, columnspan=3, sticky="w"
        )
        output_frame = ttk.Frame(frame)
        output_frame.grid(row=7, column=0, columnspan=3, sticky="nsew")
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(0, weight=1)
        self.output = tk.Text(output_frame, width=76, height=18, wrap="word")
        self.output.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(output_frame, command=self.output.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.output.configure(yscrollcommand=scrollbar.set, state="disabled")
        ttk.Button(frame, text="Close", command=root.destroy).grid(
            row=8, column=2, sticky="e", pady=(8, 0)
        )

    def _display(self, text: str) -> None:
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.configure(state="disabled")

    def _invalidate(self) -> None:
        self._display("")
        self.status.set("Select all four inputs and run review.")

    def choose(self, index: int) -> None:
        label, pattern = _INPUTS[index]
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
        self._paths[index] = Path(path)
        self.selection[index].set("Selected")
        self._invalidate()

    def clear(self) -> None:
        self._paths.clear()
        for label in self.selection:
            label.set("Not selected")
        self._invalidate()

    def _run(self, *, draft: bool) -> None:
        self._invalidate()
        if len(self._paths) != len(_INPUTS):
            return
        try:
            inputs = read_packet_inputs(*(self._paths[i] for i in range(len(_INPUTS))))
            if draft:
                result = review_report_from_inputs(*inputs)
            else:
                result = packet_result(build_packet(*inputs))
        except (ValueError, OSError):
            self.status.set("Cannot read or validate the selected local inputs.")
            return
        self._display(json.dumps(result, indent=2, sort_keys=True))
        self.status.set(
            "Local report draft complete. Human review pending."
            if draft
            else "Local declaration review complete."
        )

    def review(self) -> None:
        self._run(draft=False)

    def report(self) -> None:
        self._run(draft=True)


def main() -> None:
    root = tk.Tk()
    ContractReviewWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
