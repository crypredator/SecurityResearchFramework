# H10 — Hypothesis review scheduling

Date: 2026-12-11. Prerequisite H9 accepted locally. Alpha NO-GO.

Derived metadata-only schedule of existing source-bound ResearchReview.
No schema change, new detector, native analysis pass, parsing or I/O.
Keep every exact CrossEvidenceRow. Bind H1/H2 single-exchange questions
and H7/H8/H9 questions to their original direct memberships, with topic
defined as exact target occurrence ID and question kind. A topic is not
a unique vulnerability or application resource. Preserve all typed IDs,
alternatives and unresolved premises in the original group.

Stable order: exact multi-source questions before single-exchange
questions, canonical occurrence tuples as tie-breaker. Assign new and
repeated topics against previously scheduled groups. Groups with no
new topic follow all topic-bearing primary groups. Native review-only
groups follow, then inventory-only groups. No group discarded. No use
of counts of signals, alternatives, unresolved premises, raw values,
oracle labels, severity, probability, or assumed independent evidence.
Not a confidence, risk, actual cost or vulnerability ranking.
Time complexity O(G log G + Q log Q) apart from existing report
projection and membership operations; bounded by existing report caps.

Cross-evidence tab displays schedule tier and topic counts; retain
capture positions and actual ordered H7/H8 pairs or H9 windows
separately. Target position explicitly shown. One/two exchange navigation
unchanged; larger groups not silently truncated. Full window metadata
available but direct full-window Verification Workspace not implemented.
No policy, scope, verification or finding gates changed.

Evaluation: unchanged V9, separate evaluate_review_order_v9.py.
Compare canonical occurrence-ID ordering and scheduled ordering at
1/2/4/8 groups per capture. Count exact positive target questions
within prefix and fixed target questions, distinct topics, total groups,
and unique referenced exchanges per capture. Equal group budgets need
not equal source-review cost or analyst time. All coverage unchanged
when all groups included. V9 seen, authored and nonrepresentative.
Additional tests of overlap, stable order, signal-count independence,
full-window chronology, empty/native/inventory groups and GUI selection.
No Codex needed. No independent real-world efficacy claim.
