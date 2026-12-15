"""Auto-hiding two-axis viewport for content that exceeds the main window."""

import tkinter as tk
from tkinter import ttk


class ScrollableViewport(ttk.Frame):
    """Keep the page body API while exposing overflow through native scrollbars."""

    def __init__(self, parent, *, padding=16):
        super().__init__(parent)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)

        style = ttk.Style(self)
        background = style.lookup("TFrame", "background") or parent.cget("background")
        self.canvas = tk.Canvas(
            self,
            background=background,
            borderwidth=0,
            highlightthickness=0,
            takefocus=0,
        )
        self.vertical = ttk.Scrollbar(
            self, orient="vertical", command=self.canvas.yview
        )
        self.horizontal = ttk.Scrollbar(
            self, orient="horizontal", command=self.canvas.xview
        )
        self.canvas.configure(
            yscrollcommand=self.vertical.set,
            xscrollcommand=self.horizontal.set,
        )
        self.canvas.grid(row=0, column=0, sticky="nsew")
        self.vertical.grid(row=0, column=1, sticky="ns")
        self.horizontal.grid(row=1, column=0, sticky="ew")

        self.body = ttk.Frame(self.canvas, padding=padding)
        self._window = self.canvas.create_window((0, 0), window=self.body, anchor="nw")
        self._syncing = False
        self._vertical_visible = True
        self._horizontal_visible = True
        self.body.bind("<Configure>", self._sync, add="+")
        self.canvas.bind("<Configure>", self._sync, add="+")

    def _sync(self, _event=None):
        if self._syncing:
            return
        self._syncing = True
        try:
            if not self.winfo_exists() or not self.canvas.winfo_exists():
                return
            # Resolve Tk geometry propagation before reading requested dimensions.
            self.update_idletasks()
            for _ in range(4):
                required_width = max(1, self.body.winfo_reqwidth())
                required_height = max(1, self.body.winfo_reqheight())
                available_width = max(1, self.canvas.winfo_width())
                available_height = max(1, self.canvas.winfo_height())
                need_horizontal = required_width > available_width + 1
                need_vertical = required_height > available_height + 1
                changed = False

                if need_horizontal != self._horizontal_visible:
                    if need_horizontal:
                        self.horizontal.grid()
                    else:
                        self.horizontal.grid_remove()
                    self._horizontal_visible = need_horizontal
                    changed = True

                if need_vertical != self._vertical_visible:
                    if need_vertical:
                        self.vertical.grid()
                    else:
                        self.vertical.grid_remove()
                    self._vertical_visible = need_vertical
                    changed = True

                if changed:
                    self.update_idletasks()
                    continue

                available_width = max(1, self.canvas.winfo_width())
                available_height = max(1, self.canvas.winfo_height())
                width = max(required_width, available_width)
                height = max(required_height, available_height)
                self.canvas.itemconfigure(self._window, width=width, height=height)
                self.canvas.configure(scrollregion=(0, 0, width, height))
                break
        except tk.TclError:
            return
        finally:
            self._syncing = False

    def reset(self):
        """Return to the top-left after the page body has been rebuilt."""
        try:
            self.canvas.xview_moveto(0)
            self.canvas.yview_moveto(0)
        except tk.TclError:
            return
        self.refresh()

    def refresh(self):
        """Recalculate requested dimensions after children are added or removed."""
        self._sync()
