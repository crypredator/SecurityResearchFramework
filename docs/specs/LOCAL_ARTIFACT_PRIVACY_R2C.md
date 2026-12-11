# R2c - standalone receipt privacy review

Scope: existing R2a/R2b utility only. No production integration.

A receipt is sensitive local metadata. Its kind is caller-declared and
its digest only supports comparison against a separately trusted
reference. Do not equate either field with authenticated provenance,
ownership, authorization, or semantic evidence.

The sole supported public projection is public_summary(): exactly
declared_kind and origin. Generic dataclass conversion, pickling,
debuggers and traceback locals are not safe public export mechanisms.
No promise of anonymity (kind itself may reveal context). The receipt
must never be automatically published.

R2b currently hides a caught OS exception using "from None", but
Python still retains it as __context__. Raise the fixed-message
exception outside the catch block instead, to avoid retaining the
caught OS exception on the ordinary call path. This is not a guarantee
against ambient caller exceptions, debugging, memory inspection, or
traceback-local capture. Do not log full exceptions or locals from
private input operations.

Acceptance: reproduce the original caught-exception retention using
synthetic data; verify the corrected exception has no caught private
exception context in an ordinary call; verify closed public projection
across declared categories, equal public projection for distinct bytes,
and no claimed authority from a matching local digest. Keep prior tests.
No target analysis, collection, parser, network or execution.
