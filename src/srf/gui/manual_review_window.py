"""Standalone local editor for manually entered report rating records."""

import tkinter as tk
from io import FileIO
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from srf.storage.manual_review_file import load_local_review, save_local_review
from srf.storage.manual_review_record import ManualReviewRecord, ReviewRating

_CRITERIA = (
    "Facts, interpretations, unknowns",
    "Declared versus established origin",
    "Local references",
    "Conflicts and missing context",
    "Basis and limitations",
    "Privacy and sharing approval",
    "Metadata versus proof",
    "Unresolved conclusions",
)
_RATINGS = tuple(rating.value for rating in ReviewRating)


def _checkout_root() -> Path | None:
    candidate = Path(__file__).resolve().parents[3]
    return candidate if (candidate / ".git").exists() else None


def _save_selected(path: str, record: ManualReviewRecord) -> None:
    destination = Path(path).resolve()
    root = _checkout_root()
    if root is not None and destination.is_relative_to(root):
        raise ValueError("review destination inside checkout")
    with FileIO(path, "xb") as handle:
        save_local_review(handle, record)


def _load_selected(path: str) -> ManualReviewRecord:
    if not Path(path).is_file():
        raise ValueError("review requires a regular file")
    with FileIO(path, "rb") as handle:
        return load_local_review(handle)


class ManualReviewWindow:
    """Explicit local editing, with no automated review decisions."""

    def __init__(self, root: tk.Tk | tk.Toplevel) -> None:
        self.root = root
        root.title("SRF - Manual report ratings")
        self.labels = tuple(tk.StringVar(master=root) for _ in range(3))
        self.ratings = tuple(
            tk.StringVar(master=root, value="unknown") for _ in _CRITERIA
        )
        self.status = tk.StringVar(master=root, value="Local-only manual ratings.")
        frame = ttk.Frame(root, padding=12)
        frame.grid(sticky="nsew")
        root.columnconfigure(0, weight=1)
        frame.columnconfigure(1, weight=1)
        ttk.Label(
            frame,
            text="Use neutral labels. Keep files outside Git and shared storage.\n"
            "Ratings are not verified findings or sharing approval.",
            wraplength=500,
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        for row, (title, var) in enumerate(
            zip(("Case ID", "Reviewer ID", "Packet version"), self.labels, strict=True),
            start=1,
        ):
            ttk.Label(frame, text=title).grid(row=row, column=0, sticky="w")
            ttk.Entry(frame, textvariable=var, width=30).grid(
                row=row, column=1, sticky="ew", pady=2
            )
        for row, (title, var) in enumerate(
            zip(_CRITERIA, self.ratings, strict=True), start=4
        ):
            ttk.Label(frame, text=f"C{row - 3}: {title}").grid(
                row=row, column=0, sticky="w"
            )
            ttk.Combobox(
                frame, textvariable=var, values=_RATINGS, state="readonly", width=12
            ).grid(row=row, column=1, sticky="w", padx=8, pady=2)
        actions = ttk.Frame(frame)
        actions.grid(row=12, column=0, columnspan=2, sticky="w", pady=8)
        for label, action in (
            ("New", self.new),
            ("Open...", self.open),
            ("Save new...", self.save),
            ("Close", self.close),
        ):
            ttk.Button(actions, text=label, command=action).pack(side="left", padx=3)
        ttk.Label(frame, textvariable=self.status, wraplength=500).grid(
            row=13, column=0, columnspan=2, sticky="w"
        )
        root.protocol("WM_DELETE_WINDOW", self.close)

    def confirm_discard(self) -> bool:
        return messagebox.askyesno(
            "Discard current form?",
            "Unsaved entries may be lost. Continue?",
            parent=self.root,
        )

    def _record(self) -> ManualReviewRecord:
        case, reviewer, version = (var.get() for var in self.labels)
        ratings = tuple(ReviewRating(var.get()) for var in self.ratings)
        return ManualReviewRecord(case, reviewer, version, ratings)

    def new(self) -> None:
        if not self.confirm_discard():
            return
        for var in self.labels:
            var.set("")
        for var in self.ratings:
            var.set("unknown")
        self.status.set("New local form.")

    def open(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root, filetypes=[("Review JSON", "*.json")]
        )
        if not path or not self.confirm_discard():
            return
        try:
            record = _load_selected(path)
        except (OSError, ValueError, RuntimeError):
            self.status.set("Open failed. Current entries retained.")
            return
        for var, value in zip(
            self.labels,
            (record.case_id, record.reviewer_id, record.packet_version),
            strict=True,
        ):
            var.set(value)
        for var, rating in zip(self.ratings, record.ratings, strict=True):
            var.set(rating.value)
        self.status.set("Local record opened.")

    def save(self) -> None:
        try:
            record = self._record()
        except (ValueError, TypeError):
            self.status.set("Invalid labels or ratings. Nothing saved.")
            return
        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Save NEW file outside Git and shared storage",
            defaultextension=".json",
            filetypes=[("Review JSON", "*.json")],
        )
        if not path:
            return
        try:
            _save_selected(path, record)
        except (OSError, ValueError, RuntimeError):
            self.status.set(
                "Save failed. Entries retained. Check the selected file; "
                "a partial file may remain. Choose a new filename."
            )
            return
        self.status.set("Local record saved to a new file.")

    def close(self) -> None:
        if self.confirm_discard():
            self.root.destroy()


def main() -> None:
    root = tk.Tk()
    ManualReviewWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
