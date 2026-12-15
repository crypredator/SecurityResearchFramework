# R5 - packaging discovery readiness diagnostic

Date: 2026-12-12. Baseline HEAD: 924aab57a237a583261c999a4a7013497aea40aa.
Scope: package discovery configuration; no full SRF build.

Working VENV Python 3.12.6, editable srf 0.1.0; setuptools and wheel
not installed there. pip cache list reported no locally built wheels
for either. Base interpreter has setuptools 80.7.1, no separate wheel
distribution. Used the existing base tooling without installation.

Before modification, a disposable synthetic project using the actual
pyproject.toml and dummy README produced a wheel with six Python files:
three intended files and three unintended files (unrelated regular
package, unrelated namespace, nested namespace). No real source or
research material was built in this probe.

Modified pyproject.toml: explicit srf/srf.* package include, namespaces
false, include-package-data false. Added ten configuration/initializer
tests in tests/test_packaging_contract.py.
After modification, repeated the synthetic wheel build with an additional
undeclared synthetic JSON fixture. pip wheel --no-index --no-deps
--no-build-isolation --no-cache-dir completed with exit 0.
Exact non-dist-info payload:
  srf/__init__.py
  srf/storage/__init__.py
  srf/storage/example.py
All three unintended Python files and JSON were absent. Temporary
directories cleaned up. No downloads or changes to VENV dependencies.

Combined focused R2-R5 pytest: 196 passed in 3.24s, zero failures/skips.
Scoped Ruff check/format, compileall, pip check and tracked git diff
--check PASS. Existing line-ending warnings. No full-project regression
or new coverage measurement.

This does not prove a full wheel/sdist is private or deployable. It
does not exclude sensitive Python files inside admitted packages.
No full product artifact, installation, upload, commit or push.
No target requests, Codex or Desktop Commander. Local Commander used.
R3c remains blocked; full Alpha NO-GO. Next: review the actual release
inventory and separately authorize publication; validate packaging in
a controlled environment without distributing unreviewed source.
