# H13b1 - Replay-bound response marker propositions: local acceptance

Date: 2026-12-11. H13a accepted locally; Alpha NO-GO.
Published base: 924aab57a237a583261c999a4a7013497aea40aa.
Local branch phase-16-9c-review-discovery. GitHub plugin independently
confirmed remote main. Existing local changes preserved; no publication.

## Implemented
ChatGPT added question_response_markers.py, public exports, specification
and 22 independent synthetic tests. New opt-in API takes original HAR
bytes, normalized source and accepted scope; existing Source Replay
validates normalized projection and byte integrity, then builds one
fresh ResearchReview and H13a projection. Require all observed request
scope matches. Exact member response IDs, including H12 intervening
members; parse each unique response once, in canonical order using
bounded strict JSON. Evaluate only literal root ok/success polarity:
all true / all false / mixed / unknown. Explicit conditional shared
meaning assumption and named positive_root_application_markers
proposition; never actual execution or premise truth. No merging
different messages, boolean coercion, absence-as-false, raw fields
except fixed marker names/ordinals/polarities. No hypothesis suppression.
All original obligations UNVERIFIED, alternatives UNASSESSED. No change
to detector, scheduling, default GUI or native proof gates. No Codex:
bounded deterministic truth table, not a complex inference algorithm.

## Independent tests
22 new passed; 108 combined focused passed in 5.90s, including H13a,
Source Replay, H12, V9/V10. Coverage 71/73 executable lines (97%),
two defensive membership rejection branches uncovered. Full regression
3695 passed, 0 failed, 0 skipped (63.72s). Ruff full, format of three
changed Python files, compileall, pip check, git diff --check passed.
CRLF warnings only. Public import tested by V10 diagnostic. Cases
include mixed markers, false, missing, wrong types, duplicates, nesting,
raw/normalized tampering, scope failure, parser budget, H12 retention,
per-response parsing deduplication, no cross-message contradiction,
no source mutation or network. No manual GUI review or external audit.

## Frozen diagnostic
V10 original runner with temporary in-process review wrapper; no
persistent runner/corpus modification. 24 runs, 14 question rows,
39 response assessments (8 CONDITIONALLY_SUPPORTED; 31 UNKNOWN due
to no root marker; 0 REFUTED, 0 CONTRADICTORY). Four identical-byte
hidden pairs yield equal semantic rows when mapping IDs to positions.
Visible exact coverage 6/8 and legitimate 0/8 retained; zero findings.
V9 evaluator 5/7 retained, 0 legitimate visible targets. V9 freeze
manifest and V10 SHA verified; V1-V8 separate rehash not performed.
The authored V10 contains no marker-level refutation in emitted
question members; new negative/contradictory behavior exercised on
separate synthetic tests, not evidence of actual FP reduction.

## Next
H13b1 only. Replay does not authenticate wire or assertion meaning.
No automatic independent policy/ownership/causality or alternative
resolution. No real HAR, active requests, dependencies, publication.
H13b2: exact question-to-native conditional rule/selection binding
and explicit proposition compatibility contract; preserve unsupported
multi-exchange windows and unknowns, no inferred policy. Prepare
independent tests before complex inference, delegate only genuinely
complex core per AGENTS.md. Alpha independent validation remains open.
