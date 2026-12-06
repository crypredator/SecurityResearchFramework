package srf.burp;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Emits a synthetic sidecar so Python can verify Java JCA Ed25519 output. */
public final class ClockCaptureInteropFixture {
    private static final String PROFILE = "srf.burp.proxy-callback-envelope.v1";
    private static final String SEMANTICS =
            "proxy_request_to_be_sent_to_response_received";
    private static final DateTimeFormatter HAR_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
                    .withZone(ZoneOffset.UTC);

    private ClockCaptureInteropFixture() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            throw new IllegalArgumentException("Expected output directory");
        }
        Path output = Path.of(args[0]);
        Files.createDirectories(output);

        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] publicDer = pair.getPublic().getEncoded();
        String keyId = hex(MessageDigest.getInstance("SHA-256").digest(publicDer));

        Instant anchorWall = Instant.parse("2026-12-05T00:00:00.000Z");
        long anchorWallMs = anchorWall.toEpochMilli();
        long anchorMono = -10_000_000_000L;
        long sessionStart = anchorMono + 1_000_000L;
        long sessionEnd = anchorMono + 60_000_000L;
        long eventStart = anchorMono + 5_000_000L;
        long eventEnd = anchorMono + 25_000_000L;
        long durationNs = eventEnd - eventStart;
        long durationMs = durationNs / 1_000_000L;
        String started = HAR_TIME.format(Instant.ofEpochMilli(anchorWallMs + 5L));

        byte[] requestBody = "{\"id\":\"7\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] responseBody = "{\"id\":\"7\",\"state\":\"open\"}".getBytes(
                java.nio.charset.StandardCharsets.UTF_8
        );
        String requestBody64 = Base64.getEncoder().encodeToString(requestBody);
        String responseBody64 = Base64.getEncoder().encodeToString(responseBody);
        List<Object> requestHeaders = List.of(
                map("name", "Content-Type", "value", "application/json")
        );
        List<Object> responseHeaders = List.of(
                map("name", "Content-Type", "value", "application/json")
        );
        Map<String, Object> harEntry = map(
                "startedDateTime", started,
                "time", durationMs,
                "request", map(
                        "method", "POST",
                        "url", "https://synthetic.invalid/item",
                        "httpVersion", "HTTP/1.1",
                        "headers", requestHeaders,
                        "cookies", List.of(),
                        "queryString", List.of(),
                        "headersSize", -1,
                        "bodySize", requestBody.length,
                        "postData", map(
                                "mimeType", "application/json",
                                "text", requestBody64,
                                "encoding", "base64"
                        )
                ),
                "response", map(
                        "status", 200,
                        "statusText", "OK",
                        "httpVersion", "HTTP/1.1",
                        "headers", responseHeaders,
                        "cookies", List.of(),
                        "redirectURL", "",
                        "headersSize", -1,
                        "bodySize", responseBody.length,
                        "content", map(
                                "size", responseBody.length,
                                "mimeType", "application/json",
                                "text", responseBody64,
                                "encoding", "base64"
                        )
                ),
                "cache", map(),
                "timings", map()
        );
        byte[] harBytes = CanonicalJson.bytes(map(
                "log", map(
                        "version", "1.2",
                        "creator", map("name", "SRF synthetic interop", "version", "0.1.1"),
                        "entries", List.of(harEntry)
                )
        ));

        String sessionId = UUID.randomUUID().toString();
        String domainId = UUID.randomUUID().toString();
        String eventId = UUID.randomUUID().toString();
        Map<String, Object> entry = map(
                "index", 0,
                "event_id", eventId,
                "source_message_id", 777,
                "clock_domain_id", domainId,
                "start_monotonic_ns", Long.toString(eventStart),
                "end_monotonic_ns", Long.toString(eventEnd),
                "duration_ns", Long.toString(durationNs),
                "start_wall_time", started,
                "duration_ms", durationMs,
                "complete", true,
                "timing_semantics", SEMANTICS
        );
        Map<String, Object> manifest = map(
                "schema", "srf.clock-attestation.v1",
                "producer", map(
                        "id", "srf-burp-clock-capture",
                        "version", "0.1.1",
                        "api_version", "2026.7",
                        "profile_id", PROFILE,
                        "profile_version", 1,
                        "key_id", keyId
                ),
                "capture", map(
                        "session_id", sessionId,
                        "clock_domain_id", domainId,
                        "clock_kind", "monotonic",
                        "clock_source", "java.lang.System.nanoTime",
                        "clock_scope", "jvm_instance",
                        "anchor_wall_time", HAR_TIME.format(anchorWall),
                        "anchor_monotonic_ns", Long.toString(anchorMono),
                        "anchor_uncertainty_ns", "1000",
                        "start_monotonic_ns", Long.toString(sessionStart),
                        "end_monotonic_ns", Long.toString(sessionEnd),
                        "status", "complete",
                        "timing_semantics", SEMANTICS,
                        "temporal_capability", "strict_order_only",
                        "overlap_capability", "not_provable",
                        "wall_mapping_status", "stable",
                        "incomplete_count", 0,
                        "orphan_response_count", 0,
                        "overflow_count", 0
                ),
                "artifact", map(
                        "format_profile", "HAR 1.2",
                        "sha256", hex(MessageDigest.getInstance("SHA-256").digest(harBytes)),
                        "size_bytes", harBytes.length,
                        "entry_count", 1
                ),
                "entries", List.of(entry)
        );

        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(CanonicalJson.bytes(manifest));
        String signatureValue = Base64.getEncoder().encodeToString(signer.sign());

        Map<String, Object> document = new LinkedHashMap<>(manifest);
        document.put("signature", map(
                "algorithm", "Ed25519",
                "key_id", keyId,
                "value", signatureValue
        ));

        Files.write(output.resolve("interop.har"), harBytes);
        Files.write(output.resolve("interop.clock.json"), CanonicalJson.bytes(document));
        Files.write(output.resolve("interop.clock-public.der"), publicDer);
        System.out.println("JAVA_INTEROP_FIXTURE=PASS");
        System.out.println("KEY_ID=" + keyId);
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (int index = 0; index < pairs.length; index += 2) {
            result.put((String) pairs[index], pairs[index + 1]);
        }
        return result;
    }

    private static String hex(byte[] input) {
        StringBuilder output = new StringBuilder(input.length * 2);
        for (byte value : input) {
            output.append(Character.forDigit((value >>> 4) & 0xF, 16));
            output.append(Character.forDigit(value & 0xF, 16));
        }
        return output.toString();
    }
}
