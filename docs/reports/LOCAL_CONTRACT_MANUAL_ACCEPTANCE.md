# Local Contract Review manual acceptance

Date: 2026-12-13. User-operated test, result supplied in conversation.
Current local source SHA256 matches previously accepted standalone
entrypoint (65ee84cac350fae9c2d324b83aea42f89516dbef9d810c6d85172f7bcb60e526).
Current local allowlist SHA256 4a75b048aa01e697890bd65e424eb6666708979ce9bca33ddbb9e4032fb76b65.
Published scoped baseline review branch 82f42799b72c72d980c7849747eb7c4346265eb0.

The user supplied a screenshot of the successfully opened standalone
Local Contract Review window and subsequently supplied its draft JSON.
The requested synthetic scenario used a Python calculate declaration
with an int return annotation, and a TOML timeout of 30 against an
explicit expected value of 60. Actual input file bytes were not
independently inspected in this manual test.

Observed draft fields from the user-supplied result:
- Python requirement index 0: match.
- TOML requirement index 0: value_mismatch.
- declared_contract_disposition: review_required.
- replay: python reproduced, toml reproduced.
- report_disposition: hold.
- assessment: unresolved.
- Authority attributes: not_verified, origin caller_supplied.
- Missing runtime, effective configuration, relationship and contract
  completeness context recorded.
- Human privacy review pending, sharing approval not_established.
No source code, actual values, identifiers or input paths visible
in the supplied draft.

All five expected functional outcomes matched. Screenshot and output
support user-reported standalone launch and draft generation PASS
for this scenario. This is not a new independent benchmark, not an
inspection of the actual input bytes, and not verification of the
precise running binary. It does not establish full main-GUI visual
acceptance, real-world configuration behavior, security findings or
sharing approval. No screenshot or raw submitted JSON stored in Git.

No production/test modification or new full regression in this manual
acceptance record. Existing scoped automated acceptance remains valid
for its recorded configuration. Default Tk stability, full product
distribution/installation and Independent Benchmark remain open.
