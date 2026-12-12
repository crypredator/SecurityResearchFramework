# R5 - packaging discovery and privacy baseline

The project uses setuptools with src layout. Package discovery shall be
restricted to srf and its regular subpackages (explicit __init__.py).
Implicit namespace discovery and implicit package data inclusion shall
be disabled. Any future required non-Python resource must be reviewed
and explicitly declared. Current nine package directories have initializers.

This is a defense-in-depth configuration, not a release content allowlist.
Python source under an admitted package can still be included, and sdist
rules differ from wheel rules. Never place real research material or secrets
in a package directory. The final distribution must be checked against a
separately reviewed file inventory, including metadata and any source
distribution. Do not publish unreviewed working-tree contents.

Acceptance: parse the current configuration with tomllib, check existing
package initializers, and build a synthetic wheel without network access
using the actual packaging configuration. Synthetic unrelated regular
package, unrelated namespace and namespace nested inside srf must not
be admitted. Synthetic undeclared JSON must not be included. Expected
regular source files must remain present. Use a disposable directory and
no modification of the installed working environment.
