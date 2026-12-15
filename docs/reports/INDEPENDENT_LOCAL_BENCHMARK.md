# Independent external TOML subset benchmark

Status: external fixture compatibility PASS; full independent benchmark HOLD.
Baseline local HEAD and remote main: 924aab57a237a583261c999a4a7013497aea40aa.
Remote review branch: 9b2ba768d4196f8f23798d358f7d81fdeaac4705 (unchanged).
Local Commander, Python 3.12.6. Production modules unchanged.

## Frozen source and selection

Upstream: https://github.com/toml-lang/toml-test/tree/v1.4.0
Commit: 2eba28c79c88ad0d46844f2b716e06382d12ec36
Tree: d000ca39cf423e6168070d4488a2a4510c1b9e0d
Selection before evaluation: first two valid and first two invalid TOML
paths in each of bool, integer, string, key and table groups, in the
returned complete Git tree order. Only one valid bool case exists.
All 19 selected material blobs and nine valid JSON oracles verified
against upstream Git blob SHA-1 after UTF-8 transfer; no fixture dropped.
Public inputs transferred as data only, no fixture execution. No external
requests to targets and no private research data transferred.

Runner: scripts/benchmark_local_toml.py, reads JSON fixture rows (path,
sha, label, data, and expected_sha/expected for valid cases). It checks
upstream blob IDs before invoking ASA-3 and ERI. Valid JSON oracles are
translated into explicit equality contracts for supported scalar values
and literal key paths. Arrays and other unsupported nodes are excluded,
not counted as passes. Invalid TOML uses an empty contract and must be
rejected. ERI uses a fixed synthetic Python source and matching contract;
for valid TOML, checks both replays, expected declared disposition,
observation count, unresolved assessment and report HOLD. For invalid
TOML, expects rejection. ERI expectations are locally specified, not
independent report judgments.

## Per-case manifest and observed results

Paths below are relative to upstream tests/. For valid rows, the second
blob is the matching .json oracle. All selected rows met the stated
acceptance expectations.

| Path | TOML blob | JSON oracle blob | Matched / eligible | Excluded nodes |
|---|---|---|---:|---:|
| valid/bool/bool.toml | a8a829b34de9bcc694b0886bd82cde6fc40d9dbf | be47d6d046d172d60c238e8367ec3fd707dab56c | 2/2 | 0 |
| valid/integer/integer.toml | b62de30aee0e36f753cb74a1b781118536b306c4 | eee9758068894d30f821ae99515f381c62490822 | 4/4 | 0 |
| valid/integer/literals.toml | a07859047f036181511c419b36feca5c68176f94 | 1a8555bddd80974ff52fd1e2e06d9613904d51f3 | 9/9 | 0 |
| valid/string/double-quote-escape.toml | 78e7e72927950582936638534f49a8c6da87b225 | 0c4ac37e0a95e4dbaedf947d1508af8aaa9f1ffa | 1/1 | 0 |
| valid/string/empty.toml | e37e6815bc73dd2bc5d0b7b9037b8c79d7125306 | efe96c36335deb6d6224afb10b236de6ea65eb52 | 1/1 | 0 |
| valid/key/alphanum.toml | 0632e9ccde38c0497cee287587b82c79221fe6c8 | a54e1d3515d573d6893fc30beb523b7a8f75f050 | 10/10 | 0 |
| valid/key/case-sensitive.toml | e02b3a51ad0fde5400da5c9d1a633883cbf7141d | 1f205d20cde335e01ee4efb231166d53a2d6efc0 | 6/6 | 2 |
| valid/table/array-implicit-and-explicit-after.toml | bab8d6195775780f5984dba8445ea90ad81fa802 | de156c5b52acb7383c490c3c28b7d81b7066909c | 1/1 | 1 |
| valid/table/array-implicit.toml | 3157ac981d37991ea98e6191aaac27b6983d2c60 | ee164c5f3b9256011005f35bb4cf405c649e8525 | 0/0 (not scored) | 1 |

All ten invalid fixtures rejected by both ASA-3 and ERI:
| Path | TOML blob |
|---|---|
| invalid/bool/almost-false-with-extra.toml | 047911e187ae01d30ad72647903440e550933373 |
| invalid/bool/almost-false.toml | 90d612dd87f59ad7d05090d065c6e0dae3ba9b61 |
| invalid/integer/capital-bin.toml | bea4e5e2709d5df49b6c3c3b34d77e23d4860e29 |
| invalid/integer/capital-hex.toml | bc064bb6301c32ba7dd9c1bdebc083222cd9c539 |
| invalid/string/bad-byte-escape.toml | 4c7be59f4b16cb34c0586a94b586a99e86238705 |
| invalid/string/bad-codepoint.toml | 592db75bb0c34c361e55429a7a77b4d9e63e3ab5 |
| invalid/key/after-array.toml | 5c1a1b0a9bc50fd2ab7b2bab904e452827590998 |
| invalid/key/after-table.toml | 68867842cb8e202f193075a7e721d77c6234ae02 |
| invalid/table/append-to-array-with-dotted-keys.toml | 1cae3a9b18d2c736ffb720c75b535038d6bb2e06 |
| invalid/table/append-with-dotted-keys-1.toml | 0b5b4bbfdb74bb81dede09bc2868ff2b201e5ead |

## Results and limitations

Valid accepted 9/9; invalid rejected 10/10; supported scalar matches
34/34 across eight cases with eligible scalar requirements; four
excluded oracle nodes; one valid case has no eligible scalar
requirement and remains incomplete in ERI. ERI report expectations
9/9 met; invalid rejected 10/10. All five successful batch runs exit 0.
The fixture data and valid value oracles are external, but the
selection, translation and ERI expectation checks are self-authored.
Small nonrandom subset, not a representative or blinded holdout.
No vulnerability TP/FP/TN/FN, precision, recall, scanner comparison,
or independent human report scoring can be inferred. No full TOML
decoder conformance claim.

Initial all-in-one fetch exceeded connector call limit before evaluation.
First bool runner invocation received empty stdin and failed before
evaluation; corrected by passing the fetched JSON via StringIO to the
same runner using runpy. No case excluded or replaced. Five groups
then completed. Runner initially needed Ruff formatting; formatting
only applied after measured runs. No rerun after format. Ruff check,
format check, compileall, pip check and tracked git diff check PASS.
Prior focused regression 530 passed; not rerun in this cycle.
Executed runner SHA256:
2b797105c99d893ea279b5e90eac566c6da443258e2357d59d7dc556c2f169b2
Final formatted runner SHA256:
bea898af4e6325d4996fdadcec193941b03ff426f700aa11387aeac418764a36

Production baseline SHA256:
- local_review_packet.py f71f69475f8f02105009cbed979fe5e823f39f15c8ab96b452e6ed9c5f4a1869
- local_review_report.py 7c316c1bb70e224c24881060066d097f1c09675a58327e7d1d58b5eff2bd3751
- config_contract_review.py 99524b727faf332ba289fb2a04715f707828400cfcdd54d79b7b6cf3cf155131
- python_contract_review.py f77a98cdcbbb1a3dbbb490feaa725d7b80b8d47159cbf9a0c387da9f7e7069dc
- local_contract_workflow.py 286770dc9065eb68ccbc818bedbbfd501ad2f9ccc7ce37c61d56428d9bab651c
- artifact_integrity.py 20f2b4c17a56e86bba1fe744296761827c88d07c2c99f0ffe27830e4775ae5ab
- local_artifact_input.py 6af1511c9459591a3cc5c59db834f30f3a3c3be2223cd0e86095684972d1a442
- python_source_summary.py ec0e72caba9c89ee4f30952b0964032e3b0bce4872fa04aa66ef132fe1121284

## Stage gate

RELEASE_BENCHMARK_PROTOCOL.md requires separately authored, pre-labelled,
family-grouped holdout and separate discovery/conditional verification
metrics. Those gates remain unmeasured. REPORT_REVIEW_R3C.md requires
12 independently authored reports and two blinded reviewers with
adjudication; none supplied. External TOML fixture compatibility is
accepted, not overall independent benchmark acceptance.

Product Integration remains a next development milestone for the scoped
local workflow; not started here and not a passed release gate. Full
Independent Benchmark HOLD. Alpha NO-GO. No production changes, new
dependencies, full regression, Codex, commit or push.
