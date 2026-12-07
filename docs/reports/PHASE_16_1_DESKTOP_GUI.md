# PHASE 16.1 - Desktop GUI Foundation

Date: 2026-12-07.

User authorized publication after technical acceptance on 2026-12-07. Parent published main: 6e658152a1c87a28e1a3f83f6aaf9c6108cfc047. The commit containing this record is the intended new main baseline, subject to remote verification.

- Local Tkinter/ttk desktop entry point: python -m srf.gui. Dashboard and HAR Import are implemented; eight remaining navigation views are explicit placeholders.
- One background worker imports a local HAR and runs the existing baseline Research Pipeline; Tk updates stay on the main thread. A new job clears old session results, duplicate starts are refused, closing discards late results; this is not cooperative cancellation.
- Review normalized missing-file validation errors and formatted the new code. GUI rejects remote paths, relative paths and Windows reparse points before opening under ordinary path conditions. These checks are not a race-proof filesystem sandbox. A real symlink creation test lacked Windows privilege; rejection was tested using a simulated reparse attribute.
- Final local pytest: 1303 passed in 17.46 s (14 new GUI tests). Ruff check, scoped formatting, compileall, pip check and diff check passed. Repository-wide format check reports two pre-existing unrelated files (har.py and test_har_import.py), left unchanged.
- Windows Tk mainloop smoke: two consecutive local imports returned 6 and 538 exchanges; import complete in both, baseline complete and partial respectively. Observed UI heartbeats during both jobs, no claim of smooth rendering or comprehensive latency measurements. No capture content exported.
- Only fixed summary counts/statuses are shown; native results retained in memory for the session. No new dependencies, CLI/Core/HAR/analyzer changes or network analysis. Privacy test blocks Python sockets/DNS; not a system-wide network isolation proof. Native file dialog is an OS component.
- Next: PHASE 16.2 local result and evidence views, then explicit advanced profile workflow. No automatic profile inference or temporal rule expansion. Manual visual/accessibility review, field accuracy and packaging remain pending.
