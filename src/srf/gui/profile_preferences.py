"""Display presets, independent of research profiles."""

import tkinter as tk
from enum import StrEnum
from tkinter import ttk
from typing import Callable


class DisplayProfile(StrEnum):
    STANDARD = "Standard (1280 x 800)"
    COMPACT = "Compact (960 x 640)"

    @property
    def geometry(self) -> str:
        if self is DisplayProfile.COMPACT:
            return "960x640"
        return "1280x800"


def profiles_view(
    parent: ttk.Frame,
    current: DisplayProfile,
    apply_profile: Callable[[DisplayProfile], None],
    *,
    persistent: bool = False,
) -> None:
    """Expose display preferences only; never edit a research profile."""
    panel = ttk.LabelFrame(parent, text="Display profiles", padding=12)
    panel.pack(anchor="nw", fill="x")
    panel.columnconfigure(1, weight=1)
    selection = tk.StringVar(master=panel, value=current.value)
    status = tk.StringVar(master=panel, value=f"Last applied: {current.value}")
    ttk.Label(panel, text="Window size").grid(row=0, column=0, sticky="w")
    ttk.Combobox(
        panel,
        textvariable=selection,
        values=tuple(profile.value for profile in DisplayProfile),
        state="readonly",
        width=28,
    ).grid(row=0, column=1, sticky="w", padx=8)

    def apply() -> None:
        try:
            profile = DisplayProfile(selection.get())
        except ValueError:
            status.set("Select a supported display profile.")
            return
        try:
            apply_profile(profile)
        except OSError:
            status.set("Cannot save display preference. Previous profile retained.")
            return
        status.set(f"Last applied: {profile.value}")

    ttk.Button(panel, text="Apply display profile", command=apply).grid(
        row=1, column=1, sticky="w", padx=8, pady=(8, 0)
    )
    ttk.Label(panel, textvariable=status).grid(
        row=2, column=0, columnspan=2, sticky="w", pady=(8, 0)
    )
    ttk.Label(
        panel,
        text=(
            "Saved locally when applied. Manual resizing remains available."
            if persistent
            else "Session-only preference. No settings are saved to disk."
        ),
        wraplength=480,
    ).grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))
    ttk.Label(
        parent,
        text=(
            "Display preferences do not change research data, authorization, "
            "scope or analysis behavior."
        ),
        wraplength=480,
    ).pack(anchor="w", pady=(12, 0))
