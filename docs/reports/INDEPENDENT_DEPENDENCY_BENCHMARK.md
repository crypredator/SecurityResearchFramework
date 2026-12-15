# External dependency declaration compatibility benchmark

Date: 2026-12-13 (local project session).
Local Commander; HEAD 924aab57a237a583261c999a4a7013497aea40aa.
No production changes.

## External oracle and method

Source: https://github.com/pypa/packaging/blob/25.0/tests/test_specifiers.py
Tag 25.0, commit f58537628042c7f29780b9d33f31597e7fc9d664,
tree f14f13b00345dd5193ffd7bd73f93aa31adc8da4.
Blob 3a2f63d59d7cd06ffe83f7e1e9e3472d33a9d964, 30731 bytes.
SHA256 417f0db966e3a4f79ff0684ea83fb390bbc53f01a6b23b70aaa4eb20d74b6af7.
Exact upstream Git blob hash verified locally before evaluation.

Selected the complete test_specifiers method's two parametrized literal
lists (expected true/false), which explicitly use prereleases=True, matching
R8's documented membership contract. Selection fixed before execution.
The external file was parsed with ast.parse; validated the decorator
shape, tuple elements, comprehension targets and literal lists with
ast.literal_eval. No upstream code or test module executed. All 163
pairs in this method included, with no case removed. Other methods
(identity, filtering, resolver selection, prerelease policy etc.) were
not evaluated. For each pair (version, specifier, expected), create
synthetic TOML [project].dependencies containing fixture-package plus
the specifier, and JSON inventory [{name: fixture-package, version:
version}]. Invoke actual parse_dependency_snapshot and
review_dependency_policy, assert exactly one result, compare its status
to the external boolean, and verify both exact-byte receipts. No package
installation, advisory lookup or network activity on the local machine.

## Observed results

Installed packaging 26.4; upstream expected cases from packaging 25.0.
Benchmark process exit 0.
- Expected declared constraint satisfied: 84; correct 84.
- Expected declared constraint mismatch: 79; correct 79.
- Total matching expected statuses: 163/163.
- Wrong statuses: 0. Evaluation errors: 0.
- Both receipts matched in every successful case.
Temporary upstream file removed after checking its SHA256.
No new runner or tests added to the repository. Inline diagnostic only;
reproduction method and source identifiers above retained.
Pip Check and tracked Git Diff Check PASS; existing CRLF warnings.
Prior 569-test focused regression not rerun.

Local SHA256:
dependency_policy_review.py 49ddb9185572154e0bc7de5ad45b1b850a7be8e91f4f1d63947ac8f6b7e495e2
dependency_snapshot.py 92f7a671711bfa39472fdf6541a50d46cfad4aa136433b3714b6126f0d85c75c
artifact_integrity.py 20f2b4c17a56e86bba1fe744296761827c88d07c2c99f0ffe27830e4775ae5ab

## Interpretation and outstanding gate

The oracle is externally authored, but SRF itself uses packaging.
This is a compatibility check of the R6/R8 integration, not an
independent implementation of PEP 440, a dependency resolver,
a vulnerability-discovery benchmark or an independent review pilot.
No security precision/recall, comparison with scanners or release
readiness follows. No new independent R3c submissions identified in
checked project records. Earlier DISCOVERY_HOLDOUT_V1_EVALUATION.md
is explicitly a self-authored diagnostic of an older baseline,
not an externally authored holdout. Its metrics cannot be carried
forward as current independent results. Full Independent Benchmark
remains HOLD on the external report corpus/reviewers and representative
prelabelled discovery/verification evaluation.

No further infrastructure or parser compatibility extensions required
to address those missing independent inputs. Use separate participant
assignments in docs/specs/INDEPENDENT_REVIEW_HANDOFF.md and collect
actual frozen materials and ratings outside Git. Product Integration
scoped PASS unchanged. Alpha NO-GO. No Codex, actual research data,
external target requests, commit or push.
