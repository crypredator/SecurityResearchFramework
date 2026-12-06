# PHASE 14.3.4a — Clock Domain Provenance Scope

**Date:** 2026-12-05
**Baseline:** 772bb320d8ef7a14563edc8d2b2fd4339026c37b
**Status:** Approved prototype implementation in progress — Burp runtime validation and phase acceptance pending.
**Parent:** PHASE 14.3.4 Concurrency; master contract PHASE 14.3 v1.0, especially §7, §8, §10–12 and §14–17.

## 1. Goal

Define a verifiable, versioned provenance contract that can establish whether timing observations for specific HAR entries share one clock domain. The contract must bind timing evidence to the exact imported artifact and exact entry occurrences, and fail closed after any silent edit, reorder, ambiguous remapping, missing or conflicting provenance.

The output of this phase is either:

1. an accepted, testable producer/sidecar contract that can support the temporal relations required by PHASE 14.3.4; or
2. the explicit decision **NO SUFFICIENT STANDARD HAR PROVENANCE**, leaving cross-entry temporal relations unknown for ordinary HAR imports until a trusted producer is available.

## 2. Non-goals and hard boundaries

- Do not infer a shared clock from one HAR file, one log.creator, one timezone, close timestamps, filename, array order, connection ID, blob digest or a common import receipt.
- Do not claim that a clock-domain proof establishes server-side concurrency, backend commit order, causality or transaction isolation.
- Do not alter master contract §7 or the PHASE 14.3.4 temporal equations without a separate explicit decision.
- Do not treat a digital signature as proof that the producer's clock was truthful or the capture host uncompromised.
- No active target interaction, replay, network I/O by SRF, DNS, subprocess, persistent capture service or automatic traffic generation.
- No real HAR, credentials, JWTs, cookies, PII or customer data in Git or public test fixtures.
- The original document began as a design scope. The user approved the Proxy-only signed-sidecar prototype on 2026-12-05. Implementation is restricted to the HTTP provenance verifier, its tests and the separate Burp extension project described in §18 and §23. No Core model, Stage A/B/C analyzer, master temporal contract or Stage D analyzer changes are authorized by this scope.

## 3. Executive finding

**Ordinary HAR 1.2 does not carry sufficient clock-domain provenance.** The commonly linked W3C HAR document is an abandoned draft, explicitly marked “DO NOT USE”; it describes the de-facto HAR 1.2 structure but is not a current W3C-published standard. Its entry fields describe a timestamp and elapsed duration, not a clock identity, capture-session identity, monotonic source, source attestation or integrity chain.

The current SRF importer therefore cannot establish G0 from HAR fields alone. The safe default remains:

- ordinary HAR without a trusted attestation: cross-entry temporal relation = unknown;
- attested entry pair with verified, supported same-domain timing: evaluate the master §7 temporal relation;
- different clock domains, ambiguous entry mapping, partial timing or failed signature: unknown.

The most promising implementation direction is a detached, signed sidecar produced by a narrowly supported capture producer, initially investigated against Burp Suite Montoya API. The Montoya API exposes useful timing and identity surfaces, but its public documentation does not explicitly guarantee that all TimingData values share one monotonic clock domain. This is a prototype/validation lead, not an accepted proof yet.

## 4. Verified facts — current SRF baseline

### 4.1 Import and provenance models

- ArtifactBlob.from_bytes(raw) computes SHA-256 over the exact raw input bytes. This establishes byte identity, not source authenticity.
- ArtifactReceipt binds a case, blob digest, registration key and a caller-supplied source label. The source label is not an authenticated producer identity.
- SourceRecordOccurrence is keyed by case, blob digest, locator profile and original entry position. Repeated imports of the same blob reuse the same occurrence identity; different positions remain distinct even when entry contents are identical.
- ReceiptOccurrenceLink binds a receipt to an occurrence. A new receipt does not create a new observed HTTP event.
- NormalizedExchange currently contains position, started, duration_ms, timings_ms and normalized messages. It has no clock-domain ID, capture-session ID, timing-source ID, source precision, uncertainty or attestation reference.
- ImportRun records adapter/version, format/parser versions, import timestamp, options and status. It has no exporter clock provenance.
- Core Timing has timestamp source, precision and uncertainty fields, but no clock-domain identity; the current HAR importer does not populate it.
- The importer reads and registers exact raw bytes before JSON decoding, enumerates log.entries by original array position, copies startedDateTime and time, and does not sort entries to manufacture order.
- The in-memory ImportResult contains a receipt and normalized exchanges, but no verified clock attestation. The original blob digest is available through the receipt.

### 4.2 Existing contract boundaries

- Master contract §7 requires original HAR started and duration, valid timestamp precision/offset, conservative uncertainty bounds and a positively justified common exporter clock domain.
- Master contract §7 explicitly states that a single blob can contain merged clocks and that blob identity does not establish a common clock.
- HTTP Import Adapter contract §10 says to preserve timestamp, duration, precision and source separately, and that interval overlap does not prove a race.
- Core Observation Model states that SHA-256 verifies exact artifact bytes but does not authenticate the source.
- PHASE 14.3.4 scope prohibits silent changes to Core/HAR models and requires a separate source-contract decision if its allowlist is insufficient.

## 5. Verified public-source facts

### 5.1 HAR 1.2 dialect

The W3C repository document currently linked by the project says that it was never published by the W3C Web Performance Working Group and has been abandoned. It describes:

- log.creator as the application name/version;
- entries[].startedDateTime as the request-start date/time;
- entries[].time as total elapsed request time;
- entries[].timings as timing components;
- entries[].connection as a connection identifier whose uniqueness is not guaranteed in every case;
- sorting entries by startedDateTime as preferred, while readers must check ordering themselves;
- vendor-specific fields prefixed with underscore, which parsers must ignore when the file was not written by the same tool.

None of these fields identifies a shared clock domain or proves that entries were produced by one clock. A vendor extension field is data, not proof: it becomes usable only under a separately verified producer and integrity contract.

### 5.2 Burp Suite documentation and Montoya API

Current PortSwigger documentation for Proxy HTTP history describes a record of traffic passing through Burp Proxy and exposes a request time, a start-response timer and an end-response timer. The documented history is Proxy traffic, not a guarantee of complete traffic from every Burp tool.

The current Montoya API documentation (2026.7) exposes:

- Proxy.history() and Proxy request/response handlers;
- ProxyHttpRequestResponse.id(), described as an ID within HTTP history;
- ProxyHttpRequestResponse.time(), described as the time Burp Proxy received the request;
- ProxyHttpRequestResponse.timingData();
- TimingData.timeRequestSent(), described as the time Burp issued the request;
- durations from request-sent to response-start and response-end;
- HttpHandler callbacks for requests about to be sent and responses already received from any Burp tool;
- matching messageId values on a request and its corresponding response;
- ToolSource information.

Additional ProxyHttpRequestResponse facts verified in the 2026.7 Javadocs:
- Proxy.history() returns all items in Proxy HTTP history; it is not itself a capture-session boundary. The producer must establish a capture window or an explicit selected-item set and must not automatically attest all pre-existing history as one session.
- Each ProxyHttpRequestResponse exposes an ID within HTTP history, finalRequest() (the request sent by Burp Proxy), originalResponse() (the response received by Proxy), hasResponse(), edited() and timingData().
- The timing durations can be null when no response is returned or the response never completes. Such entries must remain incomplete; no duration may be fabricated.
- A custom exporter can create HAR and sidecar directly from the same ProxyHttpRequestResponse objects, use the history ID as a session-scoped event reference, and avoid post-export URL/body/time heuristics. The ID is only documented as unique within HTTP history; it must not be treated as globally stable across projects or process restarts.
- The edited flag must be retained. The producer should serialize the exact finalRequest and the originalResponse actually received by Proxy, while recording that editing occurred; any case where the exported representation cannot be tied to those exact objects is unsupported.

Important limitation: the API documentation describes individual timestamps and durations but does not explicitly specify a shared monotonic clock-domain guarantee across all TimingData objects, wall-clock adjustment behavior, or a bounded callback-to-network-send delay. A common Burp runtime is a plausible source-specific profile, but that proposition must be validated and must not be stated as a documented guarantee.

### 5.3 Java monotonic clock

Java documents that System.nanoTime() uses one arbitrary origin for calls within the same JVM instance and that differences are meaningful only within that JVM. It is not wall-clock/UTC time; nanosecond precision does not guarantee nanosecond resolution. Values from different JVM instances are not comparable.

This makes System.nanoTime() a strong candidate for a producer-owned per-process monotonic domain, provided the producer records the exact event boundaries needed by the rule. A callback timestamp is not automatically an actual network-send timestamp.

### 5.4 Signature and canonicalization building blocks

- RFC 8785 describes JSON Canonicalization Scheme (JCS), intended to produce invariant JSON bytes for hashing/signing. It requires strict I-JSON-compatible input and no duplicate property names. It is Informational, not Internet Standards Track.
- RFC 8032 describes EdDSA, including Ed25519. Ed25519 is a candidate detached-signature algorithm, subject to dependency, key-storage and compatibility review.
- A signature authenticates the signed manifest relative to a trusted key. It does not prove the correctness of the clock, the honesty of the producer, or the absence of host compromise.

## 6. Threat model

The verifier must consider at least these threats:

| Threat | Required behavior |
| --- | --- |
| HAR edited after export | Exact raw-blob digest mismatch; reject attestation |
| Entry reordered | Exact blob digest mismatch; never remap by URL/time heuristics |
| Entries merged from two captures | Per-entry clock domains remain distinct; cross-domain comparisons are unknown |
| Entry duplicated or removed | Entry count/index/event-ID mismatch; affected membership incomplete |
| Same content appears at two positions | Preserve distinct occurrence IDs; require distinct producer event IDs before treating them as separate attempts |
| Sidecar copied to another HAR | Blob digest mismatch |
| Sidecar replayed with identical HAR | Provenance remains for the same blob; re-import does not create new events |
| Sidecar modified | Signature verification fails |
| Unknown or unpinned signing key | No trust; treat as unattested |
| Sidecar supplies its own public key | Do not trust that key automatically |
| Producer key compromised | Signature no longer establishes trustworthy provenance; revoke/untrust key |
| Burp process restarts | New clock domain; never compare monotonic values across process instances |
| Multiple exporters or time sources | Separate clock-domain IDs; no cross-domain temporal relation |
| System wall clock jumps | Detect through producer clock checks or mark affected interval unknown |
| Extension starts after old history already exists | Do not attest old entries unless their capture events were observed and can be bound unambiguously |
| User edits request/response in Burp | Preserve the edited flag and exact final representation; reject or explicitly classify unsupported edited records |
| Capture callback is missing | Entry remains unbound/incomplete; no negative conclusion |
| Malicious local administrator controls producer and key | Out of scope for local sidecar integrity; do not claim protection against a compromised capture host |

## 7. Options

### Option A — no clock proof for ordinary HAR

**Behavior:** accept the HAR as an ordinary source artifact, but set cross-entry temporal relations to unknown.

Advantages:
- no new dependency, API, key management or capture tooling;
- fully compatible with current import behavior;
- no new trust assumptions.

Limitations:
- Race, TOCTOU and Stale State cannot use cross-entry time from ordinary HAR;
- only non-temporal Conflicting State Transition can potentially be evaluated;
- does not complete PHASE 14.3.4.

This is the mandatory fail-closed fallback, not the desired final capability.

### Option B — detached trusted sidecar attestation

A trusted producer emits a sidecar next to the exact HAR. The sidecar binds the exact raw HAR bytes, each entry index and event identity, timing source, clock-domain identity, precision/uncertainty and producer version. It is digitally signed by a producer key already trusted by the local SRF configuration.

Advantages:
- explicit trust chain and exact artifact binding;
- detects edits, reordering, merge, truncation and sidecar substitution;
- supports per-entry clock domains, including a HAR containing multiple source sessions;
- can carry provenance not representable in standard HAR.

Limitations:
- requires a trusted producer and explicit key provisioning;
- a signature does not establish the truth of the clock source;
- requires a new import/provenance API and versioned schema;
- cannot be retroactively generated from an arbitrary HAR without an unambiguous source-to-entry mapping.

### Option C — exporter-specific timing profile

A narrow profile may trust a documented exporter/API source only for exact supported versions and capture conditions. The profile must establish:
- which API produces each timestamp and duration;
- whether those values share one domain within one runtime;
- whether wall-clock changes, process restart, history persistence or project merge can mix domains;
- how exact request/response events map to HAR entry positions;
- which entries are excluded (for example, old history, edited items, incomplete response, unknown tool source).

The selected prototype uses Proxy-specific request/response callbacks plus Java System.nanoTime(), not Montoya TimingData as its primary timing source. Montoya documents the callback boundaries and message identity; Java documents nanoTime as an elapsed-time source whose values are comparable only within one JVM. Runtime validation remains mandatory. The API does not establish ordering relative to every third-party extension handler, so captured content is an observation at this extension's callback boundary, not an unconditional wire-byte attestation.

## 8. Selected architecture — signed sidecar + Proxy callback-envelope profile, A as fallback

The selected prototype uses a detached Ed25519 sidecar and a narrow Burp Montoya profile. The extension creates its own HAR and sidecar from the same captured records; it does not retrofit provenance onto arbitrary browser HAR files.

**Supported source:** Burp Proxy traffic observed only while the user explicitly starts a capture session.

**Selected event boundaries:**
- `ProxyRequestHandler.handleRequestToBeSent` — sample `System.nanoTime()` at callback entry, before the Proxy sends the request onward;
- `ProxyResponseHandler.handleResponseReceived` — sample `System.nanoTime()` at callback entry, after the response has been received by Proxy;
- correlate the two records using the Montoya message ID, never URL/body/timestamp heuristics.

Both callbacks execute in the extension's Burp JVM. The producer creates a random capture-session ID and clock-domain ID for each session. Values from different sessions or JVM instances are never compared. The HAR's `startedDateTime` and `time` are derived from the same monotonic samples and a single wall-clock anchor. The sidecar binds the exact raw HAR SHA-256, byte length, entry count, original entry indexes, unique event IDs, message IDs and exact monotonic interval values.

The extension records the HTTP message object as observed at its callback boundary. Montoya documentation does not establish a universal ordering guarantee against every other third-party extension handler. Therefore the profile attests the timing envelope and the exact exported snapshot, but does not claim unconditional final wire-byte fidelity when other extensions may mutate requests or responses. Controlled content validation must run with traffic-mutating extensions disabled or their ordering explicitly established.

**Capability is deliberately limited to `strict_order_only`:** the callback interval begins before the request is sent and ends after the response is received. If interval A ends strictly before interval B begins, A's response was received before B's request was sent. If the envelopes overlap, this does not prove that the actual network intervals overlapped; the relation remains unknown/possible overlap and must never satisfy the Race Condition prerequisite.

The first profile uses Proxy-specific request/response handlers, not the generic `HttpHandler` for all Burp tools. Repeater, Scanner, Intruder and other non-Proxy tools are excluded. The Montoya `ProxyHttpRequestResponse.timingData()` API remains a future comparison/validation source, not the primary timing basis: its public documentation does not explicitly guarantee a common monotonic clock domain across entries.

Incomplete responses, orphan callbacks, duplicate message IDs, resource-limit skips, unstable wall mapping or an empty capture make the sidecar partial. A partial capture can have its signature and artifact integrity verified, but it never becomes temporally eligible. Ordinary HAR without this trusted sidecar remains importable with cross-entry timing unknown.

## 9. Implemented sidecar schema — srf.clock-attestation.v1

The initial v1 wire schema is implemented in both the Python verifier and Java producer. It uses closed key sets; unknown or missing fields are rejected.

**Producer**
- `id`, `version`, `api_version`, `profile_id`, `profile_version`;
- `key_id`: SHA-256 fingerprint of the DER-encoded Ed25519 public key.

**Capture**
- random `session_id` and `clock_domain_id` per capture session;
- `clock_kind=monotonic`, `clock_source=java.lang.System.nanoTime`, `clock_scope=jvm_instance`;
- one wall-clock/monotonic anchor and its measured sample-window uncertainty;
- capture start/end monotonic values;
- `status=complete|partial`;
- exact `timing_semantics`;
- `temporal_capability=strict_order_only` and `overlap_capability=not_provable`;
- `wall_mapping_status=stable|unstable`;
- incomplete, orphan-response and bounded-resource overflow counters.

**Artifact**
- `format_profile=HAR 1.2`;
- SHA-256 of the exact raw HAR bytes, exact byte size and entry count.

**Entry map**
- original zero-based HAR entry index;
- unique random producer `event_id`;
- Proxy `source_message_id`;
- capture `clock_domain_id`;
- monotonic start/end/duration values;
- mapped HAR `startedDateTime` and integer `duration_ms`;
- completeness flag and timing semantics.

**Signature**
- `algorithm=Ed25519`, `key_id` and Base64 signature;
- signature over the canonical manifest excluding the signature field;
- no public key is embedded in the sidecar and no key trust is bootstrapped from the export directory.

Deferred fields include a Burp product version, per-entry tool/source labels, edited flags and calibration arrays. The first profile is Proxy-only and uses callback envelope semantics; it does not claim exact final wire-byte fidelity when other extensions may mutate messages.

Large monotonic nanosecond counters are decimal strings, never JSON floating-point numbers. The verifier rejects duplicate JSON members, non-finite numbers, unsafe integers, excessive nesting, excessive node count, oversized sidecars and excessive entry counts.

## 10. Exact binding and integrity rules

1. The sidecar artifact SHA-256 must equal the exact raw blob digest in the imported receipt.
2. Byte size must match the source blob metadata where available.
3. Sidecar entry count must equal the discovered HAR entry count.
4. Entry indexes must be the exact contiguous original positions 0..N-1; duplicates, gaps or out-of-range positions invalidate the mapping.
5. Producer event IDs must be unique within the capture session. If the producer cannot establish uniqueness, the affected entry is unbound.
6. Do not match entries using URL, method, body content, timestamp proximity, connection ID or response similarity. Such matching is heuristic and can silently bind the wrong event.
7. Do not rely on HAR vendor-specific custom fields for entry identity or trust. The signed sidecar binds the exact raw blob digest and each original entry index. The current producer emits no custom HAR identity marker; the verifier uses only the signed sidecar index map.
8. The signature must cover the raw blob digest, byte size, entry count, every entry index/event ID, clock-domain assignment, timing values, timing source, producer version and uncertainty.
9. Any byte edit, reserialization, reordering, merge, truncation or export transformation changes the raw digest and invalidates the attestation. Re-attestation must be produced from the trusted source, not by editing the old sidecar.
10. The sidecar is bound to the artifact, not a new business event. Re-import of the same exact blob must reuse the existing occurrence identities and must not increase the event count.

## 11. Clock semantics and master-contract compatibility

The verifier must distinguish three separate claims:

1. **Clock identity:** two values came from the same identified clock instance/domain.
2. **Event-boundary semantics:** the values describe the actual request-send and response-receive boundaries needed by the temporal model, rather than broad callbacks or UI/history insertion time.
3. **Measurement quality:** precision, resolution, uncertainty and possible clock adjustment are bounded well enough to apply the master §7 equations.

Proving only clock identity is insufficient if event-boundary semantics are unknown.

The current master §7 requires the original HAR `startedDateTime` and duration. The prototype generates those HAR fields from a single wall-clock anchor plus the same-JVM monotonic samples, then signs the exact HAR bytes and entry mapping. Therefore:
- sidecar metadata attests that the original HAR timestamp/duration values were derived from the declared common monotonic source;
- Stage D must continue to evaluate the original imported HAR fields under master §7 unless a separate master-contract amendment is approved;
- sidecar monotonic nanosecond values are retained for provenance verification and calibration, not silently substituted into the temporal engine;
- direct use of sidecar monotonic values as the primary temporal basis requires a separate explicit master-contract amendment and acceptance-matrix update.

Do not compare monotonic values across JVMs or capture sessions. The wall-clock anchor supplies the HAR UTC label; relative timing is derived from one monotonic domain. Millisecond HAR precision can reduce sensitivity: when strict order is not preserved by the original HAR values and the master §7 uncertainty bounds, the result remains unknown.

## 12. Signature, trust root and key lifecycle

Recommended candidate:
- canonicalize the manifest using a strict JCS-compatible implementation;
- sign with Ed25519 or another explicitly approved signature algorithm;
- pin the producer public key in a local SRF trust configuration;
- reject unknown keys and unrecognized producer/profile versions;
- support explicit key rotation and revocation;
- do not accept a key embedded in the sidecar as trusted by default.

The prototype generates a fresh Ed25519 key pair when the extension loads and keeps the private key only in memory. It exports the DER public key beside each HAR and displays the SHA-256 fingerprint in Burp. The operator must compare that fingerprint out of band and copy the public key into a separate local trust store; the export-folder key must never be trusted automatically. Because the private key is ephemeral, unloading/restarting Burp creates a new key and requires re-pinning. Persistent OS key storage is deferred.

A valid signature proves that the holder of a trusted private key signed the manifest. It does not prove that the exporter was bug-free, the operating system clock was correct, the target server used that clock, or the local host was uncompromised.

## 13. Importer and API impact — verifier implemented; Stage D integration pending

The first implementation is deliberately HTTP-specific and standalone:

- `src/srf/integrations/http/clock_provenance.py` defines immutable `ClockAttestationVerification` and `ClockEntryProvenance` results, restricted canonical JSON, strict sidecar parsing, Ed25519 verification, exact raw-blob binding, entry-index validation and a local profile allowlist.
- `src/srf/integrations/http/__init__.py` exports the verifier API.
- `pyproject.toml` adds an optional `clock-attestation` extra for `cryptography`; the default package install remains unchanged.
- `tests/test_clock_provenance.py` covers valid signatures, untrusted keys, tampering, duplicate JSON members, duplicate/reordered entry maps, partial captures, unstable wall mapping, capability downgrade attempts, parser limits and canonicalization.
- The verifier returns verified monotonic entry provenance but is not yet attached to `ImportResult` and is not yet consumed by Stage D. Ordinary `import_artifact` behavior remains unchanged.
- Stage D must eventually verify the sidecar against the exact raw blob and separately pinned public key, then consume only verifier-created provenance. Caller-created frozen models or a caller-provided key must never establish trust.

Do not add clock provenance to Core `ProtocolMessage` unless a separate Core model review establishes that it is genuinely protocol-neutral. Do not infer trusted provenance from `ImportOptions.source`, `ImportRun.adapter`, `log.creator` or caller-created frozen models.

A sidecar verifier must use a locally configured trust store. The caller must not be able to pass a new public key alongside the attestation and thereby authorize it.

## 14. Privacy and security constraints

- The sidecar must not contain raw URLs, request/response bodies, cookies, JWTs, authorization headers, resource IDs, tenant values, query values or source secrets.
- Use opaque random event/session/domain IDs; do not use OS usernames, machine names, process IDs, file paths or stable hardware identifiers.
- Do not hash raw sensitive values to create public event IDs. Hashing is not redaction.
- The raw HAR remains local and outside Git. The sidecar is also a sensitive provenance artifact and remains local.
- Public SRF results may expose only safe source selectors, occurrence references, clock-domain status and bounded timing relation labels; never expose raw attestation internals or signing secrets.
- Diagnostics must use a closed safe vocabulary and must not echo untrusted sidecar fields or validation exceptions.
- No network lookup for key discovery, timestamp authority or certificate status. Offline verification uses locally pinned trust material.

## 15. Budget and bounded-processing implications

The sidecar is untrusted input until verified. Apply strict limits before parsing/copying:
- maximum sidecar bytes;
- maximum nesting depth and object/property count;
- maximum entry mappings;
- maximum signature/key metadata size;
- maximum clock-domain count;
- maximum calibration samples per session;
- bounded canonicalization/signature work;
- no unbounded duplicate detection or event-map allocation.

Reserve sidecar parsing, canonicalization, signature verification, entry-map validation and retained provenance against the existing aggregate import/Foundation budget before creating indexes. The sidecar must not bypass existing import or Stage D limits. Current prototype ceilings are: producer 3,000 events, 1 MiB per body, 2 MiB per HTTP message, 128 MiB retained bytes, 256 headers, 8,192 characters per header field and 16,384 URL characters; verifier 2 MiB sidecar, 64 MiB HAR, 3,000 entries, depth 16 and 100,000 JSON nodes. These are conservative prototype caps; tune only after measurement and never by weakening evidence requirements.

## 16. Acceptance matrix

All fixtures are synthetic. “Temporal unknown” means no strict order or robust overlap may be emitted.

| Case | Input / mutation | Expected result |
| --- | --- | --- |
| 1 | Valid signed sidecar, pinned key, exact blob digest, complete entry map, supported producer profile | Attestation verified; only entries with same verified domain become temporally comparable |
| 2 | Ordinary HAR with valid timestamps and no sidecar | Temporal relation unknown |
| 3 | Sidecar blob digest differs by one byte | Reject attestation; temporal unknown |
| 4 | HAR reserialized with different whitespace/BOM after signing | Digest mismatch; temporal unknown |
| 5 | Entries reordered after signing | Digest mismatch; no heuristic remapping |
| 6 | Two HAR files merged but one sidecar retained | Digest mismatch; temporal unknown |
| 7 | Producer explicitly attests a merged artifact with two different per-entry clock IDs | Compare only pairs within the same domain; cross-domain unknown |
| 8 | Same exporter name/version but two distinct capture sessions/domains | No cross-session comparison |
| 9 | Duplicate event IDs or duplicate entry indexes in sidecar | Reject affected mapping; no candidate |
| 10 | Two byte-identical entries at different positions with distinct signed event IDs | Preserve two source occurrences; still require evidence that they are distinct attempts |
| 11 | Duplicate entry without a unique producer event ID | Mark ambiguous; do not use as distinct-attempt proof |
| 12 | Entry missing from sidecar or entry count mismatch | Attestation incomplete/invalid; affected group indeterminate |
| 13 | HAR import is partial due entry cap or parser error | No complete negative conclusion; only independent complete groups may be evaluated |
| 14 | Duplicate JSON property names in sidecar | Reject sidecar before signature trust |
| 15 | Signature modified, missing or invalid | Reject attestation |
| 16 | Unknown/unpinned key or unsupported producer version | Untrusted; temporal unknown |
| 17 | Sidecar embeds a new public key but trust store does not contain it | Reject; no TOFU without explicit user action |
| 18 | Burp extension unloaded/reloaded or Burp restarted | New clock domain; no cross-process comparison |
| 19 | System wall clock jumps during capture | Detect and split/invalidate domain, or mark affected times unknown |
| 20 | Only HttpHandler callback envelope is available | Disjoint envelopes may support strict ordering if bounds are proven; envelope overlap alone is only possible overlap |
| 21 | Proxy TimingData values from one supported Burp runtime | Candidate source profile; accept only after controlled common-clock and event-boundary validation |
| 22 | Proxy history item marked edited | Preserve edit status; use only exact final sent representation under an approved profile, otherwise abstain |
| 23 | Sidecar replayed with the exact same HAR bytes | Valid provenance for the same blob; no new occurrence/event identity |
| 24 | Sidecar replayed with a different case/receipt but same blob | Verify source blob binding; repeated import remains the same occurrence set |
| 25 | Zero duration, missing timestamp, insufficient precision or invalid offset | Follow master §7; no robust overlap |
| 26 | Callback/event record has request but no response | Preserve partial event; do not fabricate duration or completion |
| 27 | Same domain ID asserted by two producer processes | Reject unless the trusted producer protocol proves one shared clock instance; IDs must not be user-selected labels |
| 28 | Capture producer emits no calibration/clock-health evidence where required | Attestation may verify integrity but temporal applicability remains unknown |

## 17. Migration and compatibility

- Existing HAR imports remain supported unchanged and continue to produce no trusted clock-domain claim.
- Existing Stage A–C public APIs and serialized result contracts remain unchanged.
- The standalone verifier supports only `srf.clock-attestation.v1`; unknown versions return `unsupported_schema`. Ordinary HAR import is unaffected because sidecar verification is separate. There is no `ImportResult` or Stage D integration yet.
- A missing sidecar is not an import failure for ordinary HAR. It is a temporal applicability gap.
- A valid sidecar cannot turn a partial import into a complete capture. It only authenticates the producer's declared mapping and timing provenance.
- Re-import of the same blob preserves source occurrence identity. The attestation does not create additional observations.
- If the master temporal basis is changed from HAR wall-clock to sidecar monotonic values, update master §7, Stage D scope, synthetic matrix and public schema through a separate approved architecture revision.

## 18. Approved prototype implementation allowlist

The user approved the Proxy-only signed-sidecar prototype on 2026-12-05. Implemented files:

- `src/srf/integrations/http/clock_provenance.py` — strict sidecar parser, bounded canonical JSON, pinned-key Ed25519 verification, exact raw-HAR digest and entry-map validation, explicit profile allowlist;
- `src/srf/integrations/http/__init__.py` — narrow public exports;
- `tests/test_clock_provenance.py` — synthetic verifier acceptance and rejection tests;
- `pyproject.toml` — optional `clock-attestation` extra and dev dependency;
- `extensions/burp-clock-capture/src/main/java/srf/burp/ClockCaptureExtension.java` — passive Proxy-only capture extension;
- `extensions/burp-clock-capture/src/main/java/srf/burp/CanonicalJson.java` — deterministic sidecar serialization;
- `extensions/burp-clock-capture/src/main/resources/META-INF/services/burp.api.montoya.BurpExtension` — Montoya extension service registration;
- `extensions/burp-clock-capture/build.ps1` — Java 21-targeted build with pinned Montoya API 2026.7 checksum and self-tests;
- `extensions/burp-clock-capture/verify-interop.ps1` — Java-to-Python Ed25519 and HAR import interoperability test;
- `extensions/burp-clock-capture/src/test/java/srf/burp/ClockCaptureSelfTest.java` and `ClockCaptureInteropFixture.java` — synthetic canonicalization, signing and sidecar fixtures;
- `extensions/burp-clock-capture/README.md` and `.gitignore` — build, loading, trust and privacy instructions.

Generated API JARs, extension JARs, synthetic HARs, sidecars and public-key fixtures live only under ignored `.deps/` and `build/` directories. They are not intended for Git.

Explicitly excluded:
- `src/srf/core/models.py`;
- `src/srf/integrations/http/har.py` and existing ImportResult behavior;
- Stage A/B/C analyzers and public APIs;
- Stage D temporal analysis and candidate generation;
- the master PHASE 14.3 contract §7;
- real capture fixtures, credentials or customer data;
- network, DNS, replay or target interaction.

## 19. Definition of Done

1. User approves the selected trust model, producer scope, key provisioning and temporal source semantics.
2. A versioned sidecar schema and exact raw-blob/entry mapping contract are approved.
3. A supported producer prototype emits sidecar and HAR from the same captured records without heuristic matching.
4. Controlled tests establish request/response event identity and exact entry mapping, including duplicate and edited records.
5. Controlled tests establish whether the supported timing source shares one clock domain and has bounded precision/uncertainty across a single capture session.
6. Tests cover wall-clock adjustment, process restart, session merge, entry reorder, edit, truncation, duplicate event, sidecar replay and signature/key failures.
7. A valid signature is verified against a pre-pinned key; untrusted keys fail closed.
8. Ordinary HAR remains importable but temporal relations stay unknown.
9. No unsupported source or timing path can emit robust overlap, TOCTOU order or Stale State candidate.
10. Full existing regression remains green; new tests, lint, formatting, compileall, pip check, secret scan and git diff --check pass.
11. Report documents exact supported Burp/API versions, limitations, negative results and whether G0 is actually closed.
12. If common clock or event-boundary semantics cannot be established, record **NO SUFFICIENT STANDARD HAR PROVENANCE** and stop. Do not weaken master §7 to force acceptance.

## 20. Accepted decisions and remaining runtime gates

The user accepted the following design choices on 2026-12-05:

1. **Producer scope:** a dedicated Burp Montoya extension limited to Proxy traffic.
2. **Timing source:** per-session Java `System.nanoTime()` samples at Proxy request-to-be-sent and response-received callback entry. The master §7 contract is not amended.
3. **Trust root:** Ed25519 signature verified only against a separately pinned local DER public key. No trust-on-first-use and no sidecar key bootstrap.
4. **Coverage:** Repeater, Scanner, Intruder and other non-Proxy tools are excluded.
5. **Failure behavior:** missing, partial, ambiguous, untrusted or unstable provenance remains unknown. Evidence thresholds are not weakened.
6. **Capability:** `strict_order_only`; overlapping callback envelopes cannot prove Race Condition overlap.

Remaining gates before phase acceptance:

- load the built extension into an actual supported Burp version and validate handler registration/runtime behavior;
- verify callback message IDs correlate request/response events during controlled authorized traffic;
- validate incomplete response, orphan callback, duplicate message ID, oversized message and session stop behavior;
- validate that no other Proxy extension mutates captured messages after this handler, or explicitly treat content as callback-observed rather than final wire evidence;
- confirm the displayed fingerprint and out-of-band public-key pinning workflow;
- integrate verifier-created provenance into Stage D through an explicit trusted boundary, without changing Core or master §7;
- retain unknown for all overlapping envelopes and unsupported capture profiles.

## 21. Review conclusion

**Ordinary HAR result remains: NO SUFFICIENT STANDARD HAR PROVENANCE.**

A separate Burp Proxy callback-envelope prototype now exists and passes compilation plus synthetic Java-to-Python signature and HAR-import interoperability checks. This is not yet a validated live Burp producer. Its only proposed temporal capability is strict ordering when one callback envelope ends before another begins. It cannot prove overlap and cannot independently establish Race Condition.

G0 is therefore **not closed for real Burp traffic**. Do not allowlist the profile for production temporal analysis until runtime validation and Stage D integration are accepted. Ordinary HAR without the trusted sidecar remains temporally unknown. No master §7, Core model or Stage D analyzer changes have been made.

## 22. Public references

1. W3C repository's abandoned HAR draft (status, entry timing, order and custom fields):
   https://github.com/w3c/web-performance/blob/gh-pages/specs/HAR/Overview.html
2. PortSwigger — Burp Proxy HTTP history, including Time and response timers:
   https://portswigger.net/burp/documentation/desktop/tools/proxy/http-history
3. Montoya API — Proxy history and handlers:
   https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/proxy/Proxy.html
4. Montoya API — Proxy HTTP request/response, ID, time and timing data:
   https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/proxy/ProxyHttpRequestResponse.html
5. Montoya API — TimingData:
   https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/TimingData.html
6. Montoya API — HttpHandler, all Burp tools:
   https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpHandler.html
7. Montoya API — request/response message IDs:
   https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpRequestToBeSent.html
   https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/http/handler/HttpResponseReceived.html
8. Java SE — System.nanoTime semantics:
   https://docs.oracle.com/en/java/javase/26/docs/api/java.base/java/lang/System.html
9. RFC 8785 — JSON Canonicalization Scheme:
   https://www.rfc-editor.org/rfc/rfc8785.html
10. RFC 8032 — EdDSA / Ed25519:
    https://www.rfc-editor.org/rfc/rfc8032.html

11. Montoya API — ProxyRequestHandler:
    https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/proxy/http/ProxyRequestHandler.html
12. Montoya API — ProxyResponseHandler:
    https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/proxy/http/ProxyResponseHandler.html
13. Montoya API — InterceptedRequest:
    https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/proxy/http/InterceptedRequest.html
14. Montoya API — InterceptedResponse:
    https://portswigger.github.io/burp-extensions-montoya-api/javadoc/burp/api/montoya/proxy/http/InterceptedResponse.html
15. Java SE 21 — System.nanoTime:
    https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/System.html#nanoTime()

## 23. Prototype implementation addendum — 2026-12-05

### Implemented

- Python verifier and immutable result types in src/srf/integrations/http/clock_provenance.py; narrow exports from src/srf/integrations/http/__init__.py.
- Optional cryptography dependency extra and 16 synthetic verifier tests.
- Separate Java Montoya extension project in extensions/burp-clock-capture.
- Proxy-specific request-to-be-sent / response-received callback capture with messageId correlation.
- Same-JVM monotonic samples, per-session clock domain, HAR 1.2 exporter, detached Ed25519 sidecar and exported DER public key.
- Build script compiles for Java 21 and verifies the pinned Montoya API 2026.7 JAR checksum.
- Cross-language fixture verifies Java Ed25519/canonical JSON output through the Python verifier and imports a synthetic HAR with Base64 request/response bodies through the existing HTTP adapter.
- Default profile allowlist remains empty. The exported public key is not trusted from the export directory; it must be pinned out of band in a separate local trust store.

### Verification

- Full pytest: 1207 passed.
- Ruff check: PASS.
- Ruff format check for changed Python files and extension README: PASS.
- Python compileall and pip check: PASS.
- Java build and Java canonical JSON / Ed25519 self-tests: PASS.
- Java-to-Python attestation verification: PASS.
- Existing HAR importer on synthetic HAR with Base64 bodies: PASS.
- Synthetic CLI HTTP inventory: complete, one exchange, one endpoint, one operation, two messages.
- Secret-pattern/whitespace scan and git diff --check: PASS.

A full-repository ruff format --check still reports two untouched pre-existing files: src/srf/integrations/http/har.py and tests/test_har_import.py. They were not changed by this prototype.

### Explicitly not completed

- No Burp installation or running Burp process was found in the standard local locations.
- The extension has not been loaded or exercised inside Burp. Handler registration, callback behavior and interaction with other Proxy extensions remain runtime-validation gates.
- No real HAR or live target traffic was used.
- The verifier is not integrated into ImportResult or Stage D.
- No Core, Stage A/B/C, Stage D analyzer or master §7 change was made.
- The profile cannot prove Race Condition overlap. Any overlapping callback envelopes remain unknown.
- G0 remains open for real Burp traffic; PHASE 14.3.4a is not accepted.

### Local Git state

- Current branch: phase-14-2-workflow-correlation.
- HEAD = main = origin/main = 772bb320d8ef7a14563edc8d2b2fd4339026c37b.
- No commit or push was made. Build artifacts, downloaded API JAR and synthetic fixtures remain under ignored .deps/ and build/ directories.
- After actual Burp runtime validation and user acceptance, update CHANGELOG.md, DEVELOPMENT_LOG.md, PROJECT_STATUS.md and HANDOFF.md, then create a named commit and ordinary push. No force push.

## 24. Runtime hardening revision 0.1.1

See the phase report and ACTIVE_CHECKPOINT.md for verified implementation, revised budgets, Stop semantics, 1212 passing tests and remaining controlled-runtime gates. This revision supersedes previous prototype version and budget references. G0 is still open; Stage D and master section 7 remain unchanged. No automatic profile acceptance.
