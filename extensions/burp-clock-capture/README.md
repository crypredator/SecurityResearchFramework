# SRF Burp Clock Capture — experimental

This is a passive Burp Suite Montoya extension prototype for collecting Proxy-only HTTP observations with explicit clock provenance.

## What it captures

- Only traffic passing through Burp Proxy while the user has pressed **Start capture**.
- A request event at the Proxy request-to-be-sent callback.
- The matching response event at the Proxy response-received callback, correlated by Montoya message ID.
- A per-capture Java monotonic clock domain using `System.nanoTime()`.
- A HAR 1.2 file, a detached Ed25519-signed `.clock.json` sidecar, and a DER public-key file.

The exported interval is deliberately a conservative callback envelope, not an exact network interval. If envelope A ends before envelope B starts, strict order is supported. If envelopes overlap, that does **not** prove that the actual HTTP requests overlapped. This profile is therefore **strict-order-only** and cannot support Race Condition overlap claims.

The profile ID is `srf.burp.proxy-callback-envelope.v1`. SRF does not accept it for temporal analysis by default. It must pass controlled validation and be explicitly allowlisted by local policy first.

## Build

Prerequisites:
- Windows PowerShell.
- A JDK with `javac --release 21` support. The extension bytecode target is Java 21.
- Internet access for the first build to retrieve the pinned Montoya API compile-time JAR from Maven Central.

From this directory:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

The build produces:

`build\srf-burp-clock-capture-0.1.1.jar`

The Montoya API JAR is compile-time only and is not bundled into the extension JAR. Its SHA-256 is pinned in the build script. Build output and downloaded dependencies are ignored by Git.

Install the optional Python verifier dependency from the SRF repository root:

    python -m pip install -e ".[clock-attestation]"

Use the SRF virtual-environment interpreter for this command.

Run the Java-to-Python signature interoperability check with the SRF virtual environment:

```powershell
powershell -ExecutionPolicy Bypass -File .\verify-interop.ps1 -Python "C:\PROGI\Bug Hunting\instrumenti\venvs\srf\Scripts\python.exe"
```

This creates only synthetic HAR/sidecar fixtures under `build\interop` and verifies the Java Ed25519 signature using the SRF Python verifier.

## Load in Burp

1. Open Burp Suite.
2. Go to **Extensions → Installed → Add**.
3. Select extension type **Java**.
4. Select `build\srf-burp-clock-capture-0.1.1.jar`.
5. Open the **SRF Clock Capture** suite tab.
6. Press **Start capture**, send only authorized test traffic through Proxy, then press **Stop capture**.
7. Export the HAR and sidecar to a local directory outside the public repository.

The extension does not generate, replay, modify, or send requests. It returns the original Montoya request/response objects unchanged.

## Export files

For a selected `sample.har`, the extension writes:

- `sample.har` — HTTP observations, including headers and bodies.
- `sample.clock.json` — timing provenance and Ed25519 signature.
- `sample.clock-public.der` — public key in DER SubjectPublicKeyInfo format.

The private signing key is generated in memory when the extension loads. It is never written to disk and is lost when the extension unloads or Burp exits. The exported public key is **not trusted automatically**. Compare its SHA-256 fingerprint with the fingerprint displayed in Burp, then copy it to a separate local trust store. Never use the public-key file directly from the same export directory as the HAR and sidecar.

Example verification using the SRF Python API:

```python
import hashlib
import os
from pathlib import Path

from srf.integrations.http.clock_provenance import verify_clock_attestation

har = Path("sample.har").read_bytes()
sidecar = Path("sample.clock.json").read_bytes()

# This file must be copied into a separate local trust store only after
# comparing its fingerprint with the value shown in Burp during capture.
trusted_key_path = (
    Path.home() / "AppData" / "Local" / "SRF" / "clock-trust" / "burp-proxy.der"
)
public_der = trusted_key_path.read_bytes()
key_id = hashlib.sha256(public_der).hexdigest()
expected_key_id = os.environ["SRF_EXPECTED_CLOCK_KEY_SHA256"]
if key_id != expected_key_id:
    raise RuntimeError("Pinned Burp signing-key fingerprint mismatch")

result = verify_clock_attestation(
    har,
    sidecar,
    {key_id: public_der},
    # Keep empty until the profile has passed controlled validation.
    accepted_profiles={},
)
print(result.status, result.integrity_verified, result.temporal_capability)
```

A valid signature and exact artifact binding do not automatically grant temporal eligibility. The default profile allowlist is empty. If and only if controlled validation justifies strict ordering, a local caller may explicitly allowlist:

```python
accepted_profiles = {"srf.burp.proxy-callback-envelope.v1": "strict_order_only"}
```

Do not allowlist this profile as `robust_overlap`; the verifier rejects that capability.

## Resource and privacy boundaries

- Maximum 3,000 request events per capture.
- Maximum 1 MiB per request or response body.
- Maximum 2 MiB per HTTP message.
- Maximum 32 MiB retained raw capture bytes. Exact serialized HAR is capped at 64 MiB and sidecar at 2 MiB; oversize export is rejected without truncation.
- Header count and field-size limits are enforced.
- Oversized, duplicate, orphaned, incomplete, or resource-limited observations make the capture partial.
- HAR may contain cookies, authorization headers, tokens, PII, and bodies. Keep it local; never commit real captures.
- The sidecar contains opaque IDs and timing metadata only, not URLs or message contents.

## Current limitations

- Experimental producer; it has not yet been exercised inside a running Burp installation.
- The callback envelope can support strict ordering only; overlap is not proof of Race Condition.
- The profile is not allowlisted by default.
- The Python verifier is a standalone API; Stage D does not yet consume it.
- The ephemeral signing key requires explicit re-pinning after each Burp/extension restart.
- No cross-JVM or cross-capture clock comparisons are supported.

## Revision 0.1.1 ? runtime hardening

- Stop freezes the session and its final clock sample. Wait until pending responses reach zero before stopping. Callbacks after Stop are ignored; any pending exchanges at Stop make the capture partial.
- Capture snapshots and counters are synchronized with the session boundary. Unrelated responses while capture is active remain conservative orphan observations.
- The upper status area displays counters, clock drift and tolerance. The original drift threshold is unchanged; two endpoint samples do not establish continuous wall-clock stability.
- Retained raw capture budget is 32 MiB. Serialized exports are rejected before writing if HAR exceeds 64 MiB or sidecar exceeds 2 MiB. Oversized exports are not split or silently truncated.
- Use the existing SRF CLI with an explicitly chosen byte budget for larger local HAR files:

    python -m srf http inventory capture.har --max-har-mib 32 --case-id local-test

  Default is 32 MiB; hard maximum remains 64 MiB. An explicit smaller budget is still supported. The profile remains experimental and the production allowlist must remain empty.
