"""Editor for local import limits, independent of evidence and scope."""

import tkinter as tk
from tkinter import ttk
from typing import Callable

from srf.integrations.http.models import MAX_HAR_MIB

from .research_profile_store import (
    MAX_PROFILE_ENTRIES,
    SLOTS,
    ImportProfile,
    ResearchProfiles,
)


def research_profiles_view(
    parent: ttk.Frame,
    profiles: ResearchProfiles,
    apply_profile: Callable[[int, ImportProfile], None],
    *,
    persistent: bool,
    busy: bool,
) -> None:
    panel = ttk.LabelFrame(parent, text="Research import profiles", padding=12)
    panel.pack(anchor="nw", fill="x", pady=(8, 0))
    selection = tk.StringVar(master=panel, value=SLOTS[profiles.selected])
    budget = tk.StringVar(master=panel, value=str(profiles.current.budget_mib))
    entries = tk.StringVar(master=panel, value=str(profiles.current.max_entries))
    status = tk.StringVar(master=panel, value=f"Applied: {selection.get()}")
    state = "disabled" if busy else "normal"
    ttk.Label(panel, text="Profile").grid(row=0, column=0, sticky="w")
    combo = ttk.Combobox(
        panel,
        textvariable=selection,
        values=SLOTS,
        state="disabled" if busy else "readonly",
        width=24,
    )
    combo.grid(row=0, column=1, sticky="w", padx=8)

    def select(_event=None):
        if selection.get() in SLOTS:
            slot = profiles.slots[SLOTS.index(selection.get())]
            budget.set(str(slot.budget_mib))
            entries.set(str(slot.max_entries))

    combo.bind("<<ComboboxSelected>>", select)
    for row, label, variable, limit in (
        (1, "HAR byte budget (MiB)", budget, MAX_HAR_MIB),
        (2, "Normalized entry limit", entries, MAX_PROFILE_ENTRIES),
    ):
        ttk.Label(panel, text=label).grid(row=row, column=0, sticky="w")
        ttk.Spinbox(
            panel, from_=1, to=limit, textvariable=variable, width=8, state=state
        ).grid(row=row, column=1, sticky="w", padx=8)

    def apply():
        nonlocal profiles
        try:
            index = SLOTS.index(selection.get())
            raw = (budget.get(), entries.get())
            if any(not v.isascii() or not v.isdecimal() or len(v) > 5 for v in raw):
                raise ValueError
            profile = ImportProfile(*(int(v) for v in raw))
            apply_profile(index, profile)
        except ValueError:
            status.set("Invalid profile or import limits.")
            return
        except RuntimeError:
            status.set("Analysis in progress. Previous profile retained.")
            return
        except OSError:
            status.set("Cannot save research profiles. Previous profile retained.")
            return
        profiles = profiles.apply(index, profile)
        status.set(f"Applied: {selection.get()}")

    ttk.Button(panel, text="Apply research profile", command=apply, state=state).grid(
        row=3, column=1, sticky="w", padx=8, pady=(6, 0)
    )
    ttk.Label(panel, textvariable=status).grid(
        row=4, column=0, columnspan=2, sticky="w"
    )
    ttk.Label(
        panel,
        text=(
            "Saved locally; applies to future imports only."
            if persistent
            else "Session-only; applies to future imports only."
        ),
        wraplength=480,
    ).grid(row=5, column=0, columnspan=2, sticky="w")
    ttk.Label(
        panel,
        text="No scope, authorization, analyzer policy or active testing changes.",
        wraplength=480,
    ).grid(row=6, column=0, columnspan=2, sticky="w")
