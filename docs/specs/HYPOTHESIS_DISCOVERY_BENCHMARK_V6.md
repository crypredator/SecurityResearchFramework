# V6 — Identity-aware discovery coverage baseline

Frozen before first evaluation: scripts/hypothesis_discovery_holdout_v6.json
SHA-256: 9b6291163eb7b960315e94dec7be3c56e21398d58fe47b9bebce62aebbcc8b1e
Published base: 57358d5909d066672601b3fa90ffe0d8c19294d9

Four synthetic GET-only HARs, 24 occurrences: 6 stipulated policy violations,
14 benign controls, 4 unknowns. Labels and rationales are oracle-only
stipulations, never inputs to analysis. No external/blind dataset, no actual
backend policy or identity verification. Synthetic assertions and dummy
password markers are not authentic credentials. Author knows the analyzers.

Evaluate actual public build_identity_premise_review on each imported HAR
and accepted scope. Baseline inventory is the union of native_task,
structural and business_data G1 memberships (not C2; all fixtures are GET).
Additional inventory: every retained A1 reference occurrence and every
occurrence in either relevant role of a retained G3a/G3b candidate.
Report each separately and the union, with exact occurrence denominators
and scope/completeness. A membership is not a queued vulnerability
hypothesis; identity-reference membership may be common in benign traffic.
No absence-of-equality or asserted role establishes a foreign resource.

Report modeled violation coverage, benign inventory rate, unknown inventory
and unique review workload, labelled yield. Compare marginal additions.
Record excluded or incomplete captures; do not silently discard rows.
Freeze corpus and metric protocol before running; no tuning V6 labels
or detector after evaluation. Existing native pipeline unchanged.
Hash guard tolerates only LF/CRLF checkout equivalence. Disable sockets
and DNS during analysis; verify source case unchanged and no authority
promotion. No live targets, new dependencies or external upload.
Future H1 candidate algorithm must be evaluated on a new unseen corpus
after development on V6. No representative detection precision/recall.
