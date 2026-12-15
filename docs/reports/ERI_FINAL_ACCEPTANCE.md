# ERI — scoped local declaration review packet acceptance

Date: 2026-12-12. Baseline HEAD 924aab57a237a583261c999a4a7013497aea40aa.
Remote main unchanged; review/r2-r3-artifact-privacy verified at
9b2ba768d4196f8f23798d358f7d81fdeaac4705. Local Commander used after
initial offline attempt; no partial changes from that attempt.

## Implemented scope

src/srf/integrations/local_review_packet.py combines ASA-2 source and
ASA-3 configuration review results in an immutable trusted-local packet.
Four explicitly supplied byte inputs, two separate contracts, existing
bounded parsers and four R2 receipts. No new relationship is inferred
between the source and configuration. Identical receipts are not
independent evidence. Existing native HAR provenance and decision engine
remain unchanged.

replay_packet returns separate ASA replay statuses per material/contract
pair. A changed input is distinguished from a changed review result.
This operates on trusted in-memory review objects, not arbitrary
deserialized data; no signature, authenticity or authorization claim.

packet_result preserves separate aggregate statuses. Disposition:
NO_REQUIREMENTS if both contracts empty; REVIEW_REQUIRED if any
individual result is not MATCH (including ambiguous or missing);
INCOMPLETE_CONTRACTS if one contract empty and all supplied requirements
match; otherwise DECLARED_MATCH. The latter is not a runtime or security
verdict. No inference of conflicts between the separate contracts.
Optional details provide material role, zero-based requirement index,
status and fixed source reason codes. References are meaningful only
with the original local contract; no source line mapping or persistent
evidence graph. No input identifiers, raw values, paths or hashes are
projected; aggregate results may still be sensitive.

CLI:
python -m srf.integrations.local_review_packet module.py source-contract.json settings.toml config-contract.json
Optional exact --details. Uses ASA checked local file readers.
No automatic collection, storage, network or sharing. Exit 0 means
review completed, not compliance. Replay is an in-memory API only.

## Acceptance

25 new synthetic tests. Initial scoped run 123 passed in 0.85s;
one Ruff E501 in test fixed. Final combined focused R2-R10+ASA+ERI:
482 passed in 6.89s, zero failures or skips. New module coverage 98%
(68 statements, 1 missed; 16 branch outcomes, 1 partial; subprocess
main guard not measured in parent). Scoped Ruff, Format, Compileall,
Pip Check and tracked Git Diff Check PASS; existing CRLF warnings.
Source SHA256 61b64dee00147050ba13d8a4147b5bcfd10ae8f3d2678d6ba3cb57e11cb2ed45
Test SHA256 28757140c60b3c2f1d145f3262d75fbe73e7de72049390d1a7c0222cd1594bbf

No actual user materials, new dependencies, Codex, Desktop Commander,
active target requests, full-project regression, independent evaluation,
main GUI or native evidence-decision engine integration. No commit/push.
Scoped standalone local packet accepted. Broader Evidence & Reasoning
Integration is not established by this acceptance. Existing R3c and
Alpha gates remain open. Next safe verification milestone: independent
evaluation of the local declaration review and report quality workflows;
no claim of improved vulnerability detection.
