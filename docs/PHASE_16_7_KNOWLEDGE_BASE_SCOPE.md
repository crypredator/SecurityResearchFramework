# PHASE 16.7 - Local Security Knowledge Base and advisory intelligence

Date: 2026-12-08. First implementation slice 16.7.1: CISA KEV public catalog ingestion. Earlier GUI 16.6.1 and 16.6.2A accepted locally. 16.6.2B remains incomplete; intelligence work is prioritized following user feedback.

## Source and trust contract

Source format checked against the public CISA mirror schema:
https://github.com/cisagov/kev-data
https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities_schema.json

The input is caller-supplied public JSON bytes, not a research capture. No network fetch, filesystem reader, persistent database or automatic feed synchronization in this slice. No complete public snapshot was imported during acceptance. Use bounded supported schema subset: version, UTC release, exact count, required per-record fields and optional ransomware/forensic/CWE metadata. Unknown future fields are ignored, not retained. Stricter local text, date, identifier and size limits may reject otherwise valid feeds. Validate source contract compatibility on a real public snapshot before release. Digest proves byte identity, not source authenticity; source_authenticated remains false. An independently supplied expected digest is optional.

## Implementation

Owned in-memory SQLite catalog, immutable snapshot identity (SHA-256/version/release), atomic insertion, duplicate keys/CVE rejection, exact CVE lookup, no rollback of latest release, bounded snapshot history, idempotent exact re-import. Parameterized queries; 16 MiB per JSON input, 10000 entries per snapshot, 8 snapshots. Validate required text but retain only bounded vendor/product metadata, dates, CVE/CWE and selected catalog flags. No advisory prose, URLs from payload, notes or executable content retained. Public feed labels are untrusted metadata, not sanitized export for arbitrary caller inputs. Session close discards store.

Lookup returns catalog metadata with applicability=not_assessed. Missing membership is not proof of safety. No CPE/version comparison, target fingerprinting, CVE-to-finding promotion or proof of application vulnerability. No existing Core, analysis pipeline or GUI changes. No new dependency.

## Follow-up

16.7.2 is locally accepted: persistent SQLite snapshot lifecycle, bounded explicit local import, caller-selected freshness policy, schema/integrity checks and real CISA KEV compatibility. 16.7.3 is locally accepted: offline CVE/GHSA structured parsing and conservative package/version applicability with exact identity and advisory-only semantics. Real public CVEProject and GitHub advisory records were parsed; this is source compatibility, not target testing. NVD/CNA/ADP CPE applicability trees and non-empty GHSA vulnerable_functions remain UNKNOWN. 16.7.4 is the next Codex-owned CPE Applicability Tree Evaluator. KEV/advisory membership never proves a target vulnerability. No target traffic, automatic exploit verification or source-authenticity claim. Subsequent 16.8-16.11 reviewed rules, reasoning and false-positive reduction require separate contracts and practical benchmark checks.
