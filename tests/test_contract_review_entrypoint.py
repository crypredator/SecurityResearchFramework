"""Standalone contract review entrypoint with real Tk and no research inputs."""

import subprocess
import sys
import textwrap


def test_module_entrypoint_opens_local_contract_review():
    probe = textwrap.dedent(
        """
        import runpy
        import tkinter as tk
        from tkinter import ttk

        calls = []

        def walk(widget):
            for child in widget.winfo_children():
                yield child
                yield from walk(child)

        def inspect_and_close(root):
            calls.append(root)
            try:
                root.withdraw()
                root.update_idletasks()
                assert root.title() == "SRF - Local contract review"
                widgets = list(walk(root))
                labels = [
                    w.cget("text") for w in widgets
                    if isinstance(w, ttk.Button)
                ]
                assert labels.count("Choose") == 4
                assert {"Review", "Draft report", "Clear all", "Close"} <= set(labels)
                output, = (w for w in widgets if isinstance(w, tk.Text))
                assert output.cget("state") == "disabled"
                assert output.get("1.0", "end-1c") == ""
            finally:
                root.destroy()

        tk.Tk.mainloop = inspect_and_close
        runpy.run_module("srf.gui.contract_review_window", run_name="__main__")
        assert len(calls) == 1, "Standalone entrypoint did not start a window"
        print("ENTRYPOINT_OK")
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ENTRYPOINT_OK"
