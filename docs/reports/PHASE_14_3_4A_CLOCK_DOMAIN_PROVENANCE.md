# PHASE 14.3.4a — Clock Domain Provenance Prototype Report

**Date:** 2026-12-05
**Baseline:** 772bb320d8ef7a14563edc8d2b2fd4339026c37b
**Status:** Prototype implementation built; Burp runtime validation, Stage D integration and user acceptance pending.
**Decision:** Do not mark PHASE 14.3.4a complete and do not close G0 for real Burp traffic.

## 1. Executive summary

Ordinary HAR 1.2 still does not establish a shared clock domain. A separate Burp Proxy capture prototype now exists:

- Java Montoya extension observes Proxy request/response callbacks only during an explicitly started capture session.
- It correlates request and response with Montoya messageId.
- It samples System.nanoTime() at request-to-be-sent and response-received callback entry.
- It exports a HAR 1.2 file, a detached Ed25519-signed srf.clock-attestation.v1 sidecar and a DER public key.
- The Python verifier checks the signature against a separately pinned public key, exact raw HAR SHA-256, byte length, entry count, original entry indexes, event/message identity, monotonic interval consistency and the mapped HAR timestamps/durations.
- The profile is **strict-order-only**. Callback-envelope overlap cannot prove actual network overlap and must never establish a Race Condition.

The implementation has passed compilation and synthetic cross-language tests. It has not yet been loaded into a running Burp installation. The verifier is not yet connected to ImportResult or Stage D.

## 2. Selected timing model

The producer uses:

- ProxyRequestHandler.handleRequestToBeSent as the start boundary;
- ProxyResponseHandler.handleResponseReceived as the end boundary;
- one Java System.nanoTime() domain per capture session;
- a random capture-session ID and clock-domain ID;
- messageId correlation, without URL/body/time heuristics.

The interval begins before the request is sent onward and ends after the response has been received by Proxy. If interval A ends strictly before interval B begins, A's response was received before B's request was sent.

If the callback envelopes overlap, no network-overlap conclusion is made. The profile declares temporal_capability=strict_order_only and overlap_capability=not_provable.

The extension records the HTTP message object as observed at its callback boundary. Montoya does not establish a universal ordering guarantee relative to every third-party extension handler. The timing envelope is the intended evidence; final wire-byte fidelity of request/response content is not guaranteed when other extensions mutate messages. Controlled content validation must disable traffic-mutating extensions or establish their handler ordering.

## 3. Implemented artifacts

### Python verifier

- src/srf/integrations/http/clock_provenance.py
- src/srf/integrations/http/__init__.py
- tests/test_clock_provenance.py
- pyproject.toml — optional clock-attestation extra with cryptography>=44,<50.

The verifier is a standalone API. It does not modify existing HAR import behavior and does not attach provenance to ImportResult. Unknown sidecar versions, malformed schemas, duplicate JSON members, invalid signatures, unpinned keys, tampered HAR bytes, ambiguous entry mappings, partial captures and unstable clock mapping fail closed.

The default profile allowlist is empty. A valid signature alone does not grant temporal eligibility.

### Burp Montoya extension

- extensions/burp-clock-capture/src/main/java/srf/burp/ClockCaptureExtension.java
- extensions/burp-clock-capture/src/main/java/srf/burp/CanonicalJson.java
- extensions/burp-clock-capture/src/main/resources/META-INF/services/burp.api.montoya.BurpExtension
- extensions/burp-clock-capture/src/test/java/srf/burp/ClockCaptureSelfTest.java
- extensions/burp-clock-capture/src/test/java/srf/burp/ClockCaptureInteropFixture.java
- extensions/burp-clock-capture/build.ps1
- extensions/burp-clock-capture/verify-interop.ps1
- extensions/burp-clock-capture/README.md
- extensions/burp-clock-capture/.gitignore

The extension creates a new in-memory Ed25519 key pair when loaded. The private key is never written to disk. The DER public key and its fingerprint are exported/displayed. The operator must compare the fingerprint out of band and copy the key into a separate local trust store. Never trust the public key directly from the same directory as the HAR and sidecar. Restarting Burp/extension creates a new key and requires re-pinning.

### Resource limits

Producer:
- 3,000 request events;
- 1 MiB per request or response body;
- 2 MiB per HTTP message;
- 128 MiB retained capture bytes;
- 256 headers;
- 8,192 characters per header field;
- 16,384 URL characters.

Verifier:
- 2 MiB sidecar;
- 64 MiB HAR;
- 3,000 entry mappings;
- nesting depth 16;
- 100,000 JSON nodes.

Oversized, incomplete, orphaned, duplicate or resource-limited observations make the capture partial and temporally ineligible.

## 4. Verification results

| Check | Result |
|---|---:|
| Full pytest | **1207 passed** |
| Ruff check | PASS |
| Ruff format check for changed Python files and extension README | PASS |
| Python compileall | PASS |
| pip check | PASS |
| Java extension build | PASS |
| Extension JAR size | 23,770 bytes |
| Extension JAR SHA-256 | 054033fc7af5c569ec4f9c9c05fc2ff96e210501da4e42d23d4ad01159173571 |
| Java target bytecode | Java 21 |
| Montoya API | 2026.7 |
| Montoya API SHA-256 | cb852b7b883290fcc1d21b13d80fa10f5b13a0f57335d710d2b1e5956ecb2a94 |
| Java canonical JSON self-test | PASS |
| Java Ed25519 sign/verify self-test | PASS |
| Unsafe JSON integer rejection | PASS |
| Java-generated sidecar verified by Python | PASS |
| Synthetic HAR imported by existing HTTP adapter | PASS |
| Base64 request/response bodies decoded by adapter | PASS |
| Synthetic CLI HTTP inventory | complete; 1 exchange, 1 endpoint, 1 operation, 2 messages |
| Secret-pattern and whitespace scan | PASS |
| git diff --check | PASS |

A full-repository ruff format --check . still reports two untouched pre-existing files: src/srf/integrations/http/har.py and tests/test_har_import.py. They were not changed as part of this prototype. The changed Python files and extension README pass formatting checks.

## 5. Synthetic interoperability test

The Java fixture writes a synthetic HAR with Base64 request and response bodies, a signed sidecar and a DER public key. The Python verifier then:

1. computes the public-key fingerprint;
2. verifies the Ed25519 signature;
3. verifies exact raw-HAR SHA-256 and size;
4. validates the entry map and monotonic/HAR time consistency;
5. explicitly allowlists the synthetic profile for the test;
6. imports the same HAR through the existing import_artifact path;
7. verifies one complete exchange and both decoded message bodies.

Results:
- JAVA_TO_PYTHON_ATTESTATION=PASS
- HAR_IMPORT_AND_BASE64_BODIES=PASS

This is a synthetic integration test. It does not prove that the extension behaves correctly inside a live Burp process.

## 6. Current product launch

SRF is currently a Python CLI/library, not a desktop GUI. The existing user-facing CLI exposes HTTP inventory:

    Set-Location 'C:\PROGI\Bug Hunting\Analiz trafika'
    & 'C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe' -m srf --help
    & 'C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe' -m srf http inventory 'C:\path\to\authorized-capture.har' --case-id 'local-case-001'

The clock verifier is currently a Python API, not a CLI command. The new Burp extension is a separate capture producer, not a GUI for the full SRF analysis engine.

## 7. Runtime validation blocker

No Burp process, uninstall-registry entry, standard Burp installation path or Start Menu shortcut was found on the inspected workstation. Therefore:

- the extension has not been loaded into Burp;
- handler registration and actual callback order have not been runtime-tested;
- no real or live target traffic was captured;
- the producer's content snapshot behavior relative to other extensions remains unvalidated.

Do not infer runtime success from Java compilation or synthetic interop tests.

## 8. Architecture boundaries not changed

- Master PHASE 14.3 §7 remains unchanged.
- Core models remain unchanged.
- Existing HAR importer and ImportResult remain unchanged.
- Stage A/B/C analyzers remain unchanged.
- Stage D does not yet consume ClockAttestationVerification.
- No Race Condition overlap candidate can be produced from this profile.
- Ordinary HAR without a trusted sidecar remains temporally unknown.
- No real HAR, cookies, JWTs, API keys, PII or client evidence was added to the repository.

## 9. Git state and publication

- Current branch: phase-14-2-workflow-correlation.
- HEAD: 772bb320d8ef7a14563edc8d2b2fd4339026c37b.
- main and origin/main remain at the same baseline commit.
- No commit or push was made.
- Build output, downloaded Montoya API JAR and synthetic interop files are under ignored .deps/ and build/ directories.
- This prototype remains unaccepted; no release publication was attempted.

## 10. Required next steps

1. Install or locate a supported official Burp Suite installation.
2. Load extensions/burp-clock-capture/build/srf-burp-clock-capture-0.1.0.jar.
3. Run a controlled authorized Proxy capture and verify request/response messageId pairing, exact entry mapping and sidecar integrity.
4. Exercise incomplete responses, orphan callbacks, duplicate IDs, size caps, wall-clock changes, stop/export and Burp/extension restart.
5. Verify the public-key fingerprint out of band and pin the DER key in a separate local trust store.
6. Disable traffic-mutating extensions during content validation or establish their callback ordering.
7. Only after runtime validation, scope Stage D integration. Preserve master §7; if monotonic values are to become the primary comparator, obtain a separate explicit contract amendment.
8. Keep overlapping callback envelopes unknown. Do not claim Race Condition from overlap.
9. After review and acceptance, update CHANGELOG, DEVELOPMENT_LOG, PROJECT_STATUS, HANDOFF and the phase report, then create a named commit and ordinary push. No force push.

## Runtime hardening ? revision 0.1.1 (2026-12-06)

Status: code and synthetic regression checks pass; second controlled Burp runtime test required. The initial local runtime test confirmed actual extension loading, Proxy callbacks, signed export, Ed25519 verification, exact HAR binding and successful normalized import with an explicit supported byte budget. It also exposed post-Stop orphan counting, unstable wall mapping and an importer/exporter budget mismatch. No raw research evidence, URLs, credentials or signing keys are included here.

Changes:
- Stop freezes counters, snapshots and the final clock sample; both callback handlers synchronize against that boundary. In-flight incomplete entries at Stop remain partial. Unknown responses while capture is active remain orphan observations. No post-Stop response draining is performed.
- Clock drift and tolerance are displayed above the capture panel. The existing threshold is retained, and an unstable check still fails closed. The actual origin of the earlier unstable clock result cannot be established from the original sidecar, which lacks an independent ending wall-clock sample.
- The retained raw capture budget is 32 MiB; exact serialized HAR and sidecar limits are 64 MiB and 2 MiB, respectively. Exports above those limits are rejected before writing; automatic splitting is deferred.
- CLI http inventory now accepts --max-har-mib 1..64, default 8 MiB. The earlier capture imports successfully with 32 MiB.
- Producer version 0.1.1 is recognized by the verifier alongside 0.1.0; neither is implicitly approved for temporal use. Both share the experimental strict-order-only profile. The default allowlist is empty. Stage D must not trust the old producer or the revised producer without explicit runtime review.
- New synthetic tests cover CLI budget acceptance/rejection, revised producer signature verification without profile approval, Stop freezing, and stable/unstable clock drift guard.

Verification:
- Full pytest: 1212 passed (13.71 s).
- Ruff check, changed-file format checks, compileall and pip check: PASS.
- Java build, CAPTURE_STOP_FREEZE, CLOCK_DRIFT_GUARD, canonical JSON and Ed25519 self-tests: PASS.
- Java-to-Python attestation and synthetic HAR body interoperability: PASS.
- Existing local runtime HAR: CLI exit 0, complete, 408 exchanges, 816 messages, no skipped exchanges. These are aggregate inventory counts, not vulnerability findings.
- git diff --check: PASS. No commit/push.
- Revised JAR: extensions/burp-clock-capture/build/srf-burp-clock-capture-0.1.1.jar; SHA-256 510ab4481463a8aefafcdc65067f6901b540fd4047cf1d8f8148bdab10fb0e64.
- Full live runtime validation of 0.1.1 remains pending. Load the new JAR, verify its new ephemeral fingerprint, and run a short controlled local/authorized Proxy capture with unrelated browser traffic stopped. Inspect counters and clock drift at Stop and after a delay; export outside Git, verify exact binding and fail-closed behavior.

This addendum supersedes previous prototype version, resource budget and test-count values. Master section 7, Core and Stage D remain unchanged. No robust network overlap capability is established.

## Default HAR import budget update ? 2026-12-06

Approved change: default raw HAR byte budget 8 -> 32 MiB, unchanged maximum 64 MiB. Shared constants in HTTP models drive ImportOptions and CLI. Explicit lower/higher supported budgets retain their semantics. Existing historical regression fixtures continue to use their explicitly recorded 8 MiB budget. No capture, verifier, body, entry, time or analyzer limit was relaxed.

Acceptance checks: 9 MiB accepted by default and rejected with explicit 8 MiB; exact 32 MiB accepted; 32 MiB + 1 byte rejected by default and accepted with explicit 64 MiB; API above 64 MiB rejected. Full pytest 1214 passed (18.51 s); Ruff, changed Python format check, compileall, pip check and git diff --check PASS. Existing local runtime HAR imported using the default budget with exit 0, complete, 408 exchanges, 816 messages, zero skipped. No raw research evidence published.

This is an import configuration improvement, not a concurrency phase acceptance. Runtime gates remain open, production clock profile allowlist remains empty, no commit/push.

## Runtime conclusion and MVP publication decision - 2026-12-06

Revision 0.1.1 second runtime export: signature/binding verified, 538 exchanges imported under the 32 MiB default; zero orphan responses, 11 pending and two resource skips, stable wall mapping; partial capture. Controlled third export: six expected exchanges, zero pending/orphan/skips, all 15 callback interval pairs disjoint, unstable wall mapping. Integrity and import passed; temporal eligibility remains unknown even in the temporary allowlist test. The short JDK 21 diagnostic observed 0/12 threshold violations; long-run cause not established. No system time or tolerance change. User authorized publication as an experimental prototype, not full phase acceptance. G0 and time-dependent Stage D rules deferred; no production profile approval. This supersedes historical pending runtime instructions above. Next development is Unified Analysis Pipeline; see the Concurrency MVP report.
