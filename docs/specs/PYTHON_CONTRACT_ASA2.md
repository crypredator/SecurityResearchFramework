# ASA-2 - explicit local Python declaration contracts

Inputs: caller-supplied own-project UTF-8 Python source (1..256 KiB) and
UTF-8 JSON contract (1..64 KiB). No execution, import or external requests.
The contract is an array of at most 256 records, each with exactly name,
kind, docstring and return_annotation. Names are unique ASCII identifiers
(up to 128 characters, excluding Python keywords). Kind is function,
async_function or class. Both flags are strict booleans; true requires the
corresponding syntax, false imposes no requirement. Class return_annotation
must be false. Duplicate JSON object keys and duplicate names rejected.

Only direct statements in the module AST body are considered. No traversal
for nested/conditional definitions, imports, aliases or assignments.
One matching direct declaration: MATCH if required kind and flags match,
MISMATCH otherwise with explicit reason codes. Zero direct declarations:
NOT_DECLARED. Multiple direct declarations: AMBIGUOUS, regardless of kind.
A syntactic match does not establish a callable runtime binding, type
correctness, behavior, reachability or security. Decorators and rebinding
are not evaluated. AST limits follow ASA-1, including its limitations.

Immutable local result includes two R2 receipts and ordered requirement
results. Aggregate projection excludes identifiers, source and digest;
counts may still be sensitive. No automatic discovery, writes or sharing.
Caller establishes source/contract authority. No claim that all module
requirements are covered. Fixed errors for invalid inputs. No dependencies.
