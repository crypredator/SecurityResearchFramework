# ASA-1 - local Python source structure review

Accept explicitly supplied own-project UTF-8 bytes only (1..256 KiB).
Parse with Python 3.12 ast.parse, without importing, evaluating or executing
input. Count AST nodes (maximum 30000 after parsing), FunctionDef and
AsyncFunctionDef nodes including nested definitions/methods, ClassDef nodes,
function/class docstrings and return annotations. Counts describe syntax,
not callable reachability, runtime behavior, correctness or security.
AST parsing does not perform all compiler semantic checks. The byte and
post-parse node budgets do not guarantee a hard memory or time bound.
Return immutable local result with R2 exact-byte source receipt. Projection
contains aggregate counts only, no source text, identifiers or hash. Counts
may still be sensitive. No automatic discovery, network, execution or
publication. Caller establishes authority and provenance. Fixed errors for
invalid input, syntax/decoding error and node budget. No new dependency.
This is the initial structural foundation, not a vulnerability detector or
complete semantic analysis. Future analysis must establish an explicit
local contract before interpreting the observations.
