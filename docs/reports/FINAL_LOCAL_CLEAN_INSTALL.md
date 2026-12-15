# Final local clean-install and Tcl/Tk acceptance diagnostic

Date: 2026-12-13. Local Commander. HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main unchanged; review/r2-r3-artifact-privacy verified at
9b2ba768d4196f8f23798d358f7d81fdeaac4705. No production changes.

## Offline local component wheel

Temporary diagnostic distribution srf-local-components-diagnostic 0.0.0,
Python 3.12.6, actual setuptools 80.7.1 from base interpreter; current
package discovery settings preserved. Explicit allowlist of 24 source
files, not a copy of the complete worktree. No main application,
research/discovery engine, real captures, tests, secrets or CLI entrypoint
in archive. Diagnostic dependency metadata: packaging>=24.2,<27.
No wheel/setuptools installed in working VENV; no locally built packaging
wheel in cache. First environment introspection command had quoting
error (NameError); corrected via stdin.

Offline pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir
succeeded. Exact 28 wheel members (24 source files and four dist-info
files). Member uniqueness, all pinned source hashes, RECORD member set,
hashes/sizes and RECORD self-entry validated. Created fresh venv without
system site packages. Seeded packaging 26.4 by copying 30 installed
distribution files from existing VENV, excluding pycache; verified
available SHA256 and size metadata; RECORD has no self hash.
This is not installation of an independently obtained dependency wheel.
Installed diagnostic wheel offline with pip --no-index --no-deps.
From separate runtime cwd using Python -I -B verified distribution
metadata and installed import paths, artifact receipt, ASA/ERI report
replay and HOLD, dependency constraint mismatch, rating serialization,
missing R3c pairs and HOLD. Constructed all three real standalone Tk
windows, ran local contract report with synthetic files and compared
exact JSON with API. pip check PASS. Temporary project, wheel, runtime
and VENV automatically removed. All diagnostics exited 0.
No distribution to user or publication.

Pinned source SHA256:
19e8d3dd6e7c7eb49ce26aac00e2464ab55750d7a000680aea7167180daf9b30 srf/__init__.py
7de04213ad50a05bf08392e042481d802adb5bbc8c9a901c435ee062195b9b88 srf/gui/__init__.py
32051d951d30c85526a9dbc4c01578ceb508caeb158ac033b06c30ba4863b96f srf/gui/contract_review_window.py
93bd6cbf6f3bc91cc0ab0b1711dd6d0c1789ca2ec4c5578a47f37059f3553b7a srf/gui/dependency_review_window.py
8d448df0bbd993613b5145634e75bcc1daaebf0e246f52b3c1231309bdf7ed2d srf/gui/manual_review_window.py
f764cb3e3d035b095ffe65d7430e247c0530831c1cff26ff43718e0e15720ca3 srf/integrations/__init__.py
20f2b4c17a56e86bba1fe744296761827c88d07c2c99f0ffe27830e4775ae5ab srf/integrations/artifact_integrity.py
0d4d4720b8084b6ecd8daa5197d6829a69ef1cecac9dc0b55b76ccacf0cc9771 srf/integrations/artifact_metadata_export.py
99524b727faf332ba289fb2a04715f707828400cfcdd54d79b7b6cf3cf155131 srf/integrations/config_contract_review.py
c19d55bd628ab2d1cc7cef8abb259ed16d8127c618a18347b13962c6eb3fc287 srf/integrations/dependency_compare_cli.py
49ddb9185572154e0bc7de5ad45b1b850a7be8e91f4f1d63947ac8f6b7e495e2 srf/integrations/dependency_policy_review.py
750dfca963b3db0329ebf677301668aabd0d42286c8dc80912e19d84ea10e386 srf/integrations/dependency_review_cli.py
92f7a671711bfa39472fdf6541a50d46cfad4aa136433b3714b6126f0d85c75c srf/integrations/dependency_snapshot.py
80e085f6e650d6acfd1afc128fb04323483eabb8fedd1381b9bee0bc3e5be492 srf/integrations/har_privacy_summary.py
6af1511c9459591a3cc5c59db834f30f3a3c3be2223cd0e86095684972d1a442 srf/integrations/local_artifact_input.py
286770dc9065eb68ccbc818bedbbfd501ad2f9ccc7ce37c61d56428d9bab651c srf/integrations/local_contract_workflow.py
4cc80c196badfa0def3923e454447c4414ed83c38a06be425aba588582340bff srf/integrations/local_review_packet.py
7c316c1bb70e224c24881060066d097f1c09675a58327e7d1d58b5eff2bd3751 srf/integrations/local_review_report.py
f77a98cdcbbb1a3dbbb490feaa725d7b80b8d47159cbf9a0c387da9f7e7069dc srf/integrations/python_contract_review.py
ec0e72caba9c89ee4f30952b0964032e3b0bce4872fa04aa66ef132fe1121284 srf/integrations/python_source_summary.py
945c4564ea7e31ca27645da18968feeb3ea567fffc230ba987e4dc8ec5da82b5 srf/storage/__init__.py
d98bab625363624d0ca8e315cfed0b4701111d6820aea7e63c8ff6a1fb7351d8 srf/storage/manual_review_file.py
8b36e2423a84a7ce880da1cc2ad2e729153ab43a1048a88fb9d64660249c6205 srf/storage/manual_review_record.py
041b5195f01fec4818aad0297bb42a5c57a1e60810dcd0b83c792d6fc83091ff srf/storage/review_agreement.py

## Combined focused regression

All 26 profile test modules (570 tests, same as previous split run).
Two child process environments compared; no persistent system change.
Inherited environment: 569 passed, 1 failed, 5.56s, pytest exit 1.
Failure in new isolation test during Tk initialization: unable to
read ttk/scrollbar.tcl (reported no such file or directory).
Explicit TCL_LIBRARY and TK_LIBRARY set only in child process to
sys.base_prefix/tcl/tcl8.6 and sys.base_prefix/tcl/tk8.6:
570 passed in 5.57s, zero failures/skips, exit 0.
Repeat explicit environment: 570 passed in 5.89s, exit 0.
Before repeat init.tcl (25633 bytes), tk.tcl (24102 bytes),
ttk/scrollbar.tcl (3285 bytes) all readable. Evidence supports a
reproducible successful test configuration on this machine, not a
conclusive causal diagnosis or permanent runtime repair.
Pip Check and tracked Git Diff Check PASS; CRLF warnings remain.
No new test or source changes; prior focused lint/format/compileall
results remain historical, not rerun here.

## Disposition

Local component clean-install diagnostic PASS; combined focused
regression PASS in explicit Tcl/Tk process environment twice.
Default environment stability HOLD, root cause not established.
No full product clean install, full-project regression, visual GUI
inspection or native HAR engine integration claimed.
Independent Benchmark remains HOLD: external compatibility checks
and accounting previously accepted, no independent author/reviewer
submissions or adjudication available. No new independent evaluation.
Full product and release gates remain open; Alpha NO-GO.
No Codex, actual research data, new working dependencies, commit/push.
