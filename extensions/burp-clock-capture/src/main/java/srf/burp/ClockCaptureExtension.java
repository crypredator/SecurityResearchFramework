package srf.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Passive Proxy-only capture prototype.
 *
 * The measured interval is a conservative callback envelope:
 * request-to-be-sent -> response-received. It can prove strict order when
 * envelopes do not overlap; it cannot prove that overlapping envelopes are
 * overlapping network requests.
 */
public final class ClockCaptureExtension implements BurpExtension {
    private static final String VERSION = "0.1.1";
    private static final String API_VERSION = "2026.7";
    private static final String PROFILE_ID = "srf.burp.proxy-callback-envelope.v1";
    private static final String TIMING_SEMANTICS =
            "proxy_request_to_be_sent_to_response_received";

    @Override
    public void initialize(MontoyaApi api) {
        try {
            api.extension().setName("SRF Clock Capture (Experimental)");
            KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
            KeyPair keyPair = generator.generateKeyPair();
            CaptureController controller = new CaptureController(keyPair);
            api.proxy().registerRequestHandler(controller);
            api.proxy().registerResponseHandler(controller);
            api.userInterface().registerSuiteTab("SRF Clock Capture", controller.panel());
            api.logging().logToOutput(
                    "SRF Clock Capture loaded; ephemeral key fingerprint: " + controller.keyId
            );
        } catch (GeneralSecurityException exception) {
            api.logging().logToError("SRF Clock Capture could not initialize Ed25519 signing.");
            throw new IllegalStateException("SRF Clock Capture initialization failed", exception);
        }
    }

    private static final class CaptureController
            implements ProxyRequestHandler, ProxyResponseHandler {
        private static final int MAX_EVENTS = 3_000;
        private static final int MAX_BODY_BYTES = 1 << 20;
        private static final int MAX_MESSAGE_BYTES = 2 << 20;
        private static final long MAX_CAPTURE_BYTES = 32L << 20;
        private static final int MAX_HAR_BYTES = 64 << 20;
        private static final int MAX_SIDECAR_BYTES = 2 << 20;
        private static final int MAX_HEADERS = 256;
        private static final int MAX_HEADER_CHARS = 8_192;
        private static final int MAX_URL_CHARS = 16_384;
        private static final DateTimeFormatter HAR_TIME =
                DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
                        .withZone(ZoneOffset.UTC);

        private final Object lock = new Object();
        private final KeyPair keyPair;
        private final String keyId;
        private final Map<Integer, CapturedExchange> exchanges = new LinkedHashMap<>();
        private final JPanel panel = new JPanel(new BorderLayout(8, 8));
        private final JLabel status = new JLabel("Idle — capture is disabled.");
        private final JButton startButton = new JButton("Start capture");
        private final JButton stopButton = new JButton("Stop capture");
        private final JButton exportButton = new JButton("Export HAR + attestation");
        private final JButton discardButton = new JButton("Discard session");

        private volatile boolean capturing;
        private volatile boolean hasSession;
        private Instant anchorWall;
        private long anchorMono;
        private long anchorUncertainty;
        private long sessionStartMono;
        private ClockSample stoppedSample;
        private final JLabel clockStatus = new JLabel("Clock check: not sampled");
        private String sessionId;
        private String clockDomainId;
        private long retainedBytes;
        private int orphanResponses;
        private int overflowCount;

        private CaptureController(KeyPair keyPair) throws GeneralSecurityException {
            this.keyPair = keyPair;
            this.keyId = hex(MessageDigest.getInstance("SHA-256").digest(keyPair.getPublic().getEncoded()));
            buildPanel();
        }

        private JPanel panel() {
            return panel;
        }

        private void buildPanel() {
            panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
            JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT));
            controls.add(startButton);
            controls.add(stopButton);
            controls.add(exportButton);
            controls.add(discardButton);
            JPanel header = new JPanel(new BorderLayout());
            header.add(controls, BorderLayout.NORTH);
            JPanel counters = new JPanel(new java.awt.GridLayout(0, 1));
            counters.add(status);
            counters.add(clockStatus);
            header.add(counters, BorderLayout.CENTER);
            panel.add(header, BorderLayout.NORTH);

            JTextArea explanation = new JTextArea(
                    "Experimental, passive Proxy-only capture.\n"
                    + "Timing is a conservative envelope: request-to-be-sent callback to "
                    + "response-received callback.\n"
                    + "Disjoint envelopes can establish strict order. Envelope overlap does "
                    + "NOT prove a Race Condition.\n"
                    + "HAR files may contain cookies, authorization headers, tokens, PII and "
                    + "request/response bodies. Keep exports local and out of Git.\n"
                    + "The signing key is ephemeral and exists only while this extension is loaded.\n"
                    + "The exported public key must be pinned explicitly by SRF; the sidecar "
                    + "cannot establish trust by itself.\n"
                    + "Wait for pending responses to reach zero before Stop. "
                    + "Stop freezes the session; subsequent callbacks are ignored.\n"
                    + "No requests are generated, replayed, modified or sent by this extension."
            );
            explanation.setEditable(false);
            explanation.setLineWrap(true);
            explanation.setWrapStyleWord(true);
            explanation.setOpaque(false);
            panel.add(new JScrollPane(explanation), BorderLayout.CENTER);

            startButton.addActionListener(event -> startCapture());
            stopButton.addActionListener(event -> stopCapture());
            exportButton.addActionListener(event -> chooseExportPath());
            discardButton.addActionListener(event -> confirmDiscard());
            refreshStatus();
        }

        @Override
        public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest request) {
            return ProxyRequestReceivedAction.continueWith(request);
        }

        @Override
        public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest request) {
            captureRequest(request);
            return ProxyRequestToBeSentAction.continueWith(request);
        }

        @Override
        public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
            captureResponse(response);
            return ProxyResponseReceivedAction.continueWith(response);
        }

        @Override
        public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
            return ProxyResponseToBeSentAction.continueWith(response);
        }

        private void startCapture() {
            synchronized (lock) {
                if (hasSession) {
                    showMessage("Export or discard the previous session before starting another.");
                    return;
                }
                ClockSample sample = sampleClock();
                anchorWall = sample.wall;
                anchorMono = sample.monotonic;
                anchorUncertainty = sample.uncertainty;
                sessionStartMono = System.nanoTime();
                stoppedSample = null;
                sessionId = UUID.randomUUID().toString();
                clockDomainId = UUID.randomUUID().toString();
                retainedBytes = 0;
                orphanResponses = 0;
                overflowCount = 0;
                exchanges.clear();
                hasSession = true;
                capturing = true;
            }
            refreshStatus();
        }

        private void stopCapture() {
            synchronized (lock) {
                if (!hasSession || !capturing) {
                    return;
                }
                freezeCapture();
            }
            refreshStatus();
        }

        // Must be called under lock; export never samples a later clock.
        private void freezeCapture() {
            stoppedSample = sampleClock();
            capturing = false;
        }

        private void captureRequest(InterceptedRequest request) {
            long start = System.nanoTime();
            synchronized (lock) {
                if (!capturing || start < sessionStartMono) {
                    return;
                }
                try {
                    if (exchanges.containsKey(request.messageId())) {
                        overflowCount++;
                        return;
                    }
                    RequestSnapshot snapshot = RequestSnapshot.from(request);
                    if (exchanges.size() >= MAX_EVENTS
                            || retainedBytes + snapshot.rawBytes > MAX_CAPTURE_BYTES) {
                        overflowCount++;
                        freezeCapture();
                        return;
                    }
                    exchanges.put(
                            request.messageId(),
                            new CapturedExchange(
                                    request.messageId(), UUID.randomUUID().toString(), start, snapshot
                            )
                    );
                    retainedBytes += snapshot.rawBytes;
                } catch (RuntimeException exception) {
                    overflowCount++;
                } finally {
                    refreshStatus();
                }
            }
        }

        private void captureResponse(InterceptedResponse response) {
            long end = System.nanoTime();
            synchronized (lock) {
                if (!capturing || end < sessionStartMono) {
                    return;
                }
                try {
                    CapturedExchange exchange = exchanges.get(response.messageId());
                    if (exchange == null) {
                        orphanResponses++;
                        return;
                    }
                    if (exchange.response != null || end < exchange.startMono) {
                        overflowCount++;
                        return;
                    }
                    ResponseSnapshot snapshot = ResponseSnapshot.from(response);
                    if (retainedBytes + snapshot.rawBytes > MAX_CAPTURE_BYTES) {
                        overflowCount++;
                        return;
                    }
                    exchange.response = snapshot;
                    exchange.endMono = end;
                    retainedBytes += snapshot.rawBytes;
                } catch (RuntimeException exception) {
                    overflowCount++;
                } finally {
                    refreshStatus();
                }
            }
        }

        private void chooseExportPath() {
            if (!hasSession || capturing) {
                showMessage("Stop capture before exporting.");
                return;
            }
            JFileChooser chooser = new JFileChooser();
            chooser.setDialogTitle("Export SRF HAR and clock attestation");
            chooser.setFileFilter(new FileNameExtensionFilter("HAR 1.2 (*.har)", "har"));
            chooser.setSelectedFile(new java.io.File("srf-proxy-capture.har"));
            if (chooser.showSaveDialog(panel) != JFileChooser.APPROVE_OPTION) {
                return;
            }
            Path selected = chooser.getSelectedFile().toPath().toAbsolutePath();
            String filename = selected.getFileName().toString();
            if (!filename.toLowerCase().endsWith(".har")) {
                selected = selected.resolveSibling(filename + ".har");
            }
            String finalName = selected.getFileName().toString();
            Path base = selected.resolveSibling(finalName.substring(0, finalName.length() - 4));
            Path sidecar = Path.of(base.toString() + ".clock.json");
            Path publicKey = Path.of(base.toString() + ".clock-public.der");
            if (Files.exists(selected) || Files.exists(sidecar) || Files.exists(publicKey)) {
                int answer = JOptionPane.showConfirmDialog(
                        panel,
                        "One or more export files already exist. Overwrite all three files?",
                        "Confirm overwrite",
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE
                );
                if (answer != JOptionPane.YES_OPTION) {
                    return;
                }
            }
            try {
                exportTo(selected, sidecar, publicKey);
                JOptionPane.showMessageDialog(
                        panel,
                        "Export completed.\nHAR, signed sidecar and public key were written.\n"
                                + "Pin the public key explicitly in SRF before verification.",
                        "SRF capture exported",
                        JOptionPane.INFORMATION_MESSAGE
                );
            } catch (IOException | GeneralSecurityException | RuntimeException exception) {
                JOptionPane.showMessageDialog(
                        panel,
                        exception instanceof IllegalArgumentException
                                ? "Export rejected: size or serialization limit. Capture a smaller session."
                                : "Export failed. No trust or temporal eligibility was granted.",
                        "SRF export error",
                        JOptionPane.ERROR_MESSAGE
                );
            }
            refreshStatus();
        }

        private void exportTo(Path harPath, Path sidecarPath, Path publicKeyPath)
                throws IOException, GeneralSecurityException {
            List<CapturedExchange> snapshot;
            int incomplete;
            int orphanCount;
            int overflows;
            long startMono;
            ClockSample endSample;
            Instant baseWall;
            long baseMono;
            long baseUncertainty;

            synchronized (lock) {
                if (!hasSession || capturing) {
                    throw new IllegalStateException("Capture must be stopped before export.");
                }
                snapshot = new ArrayList<>(exchanges.values());
                incomplete = (int) snapshot.stream().filter(item -> item.response == null).count();
                orphanCount = orphanResponses;
                overflows = overflowCount;
                startMono = sessionStartMono;
                baseWall = anchorWall;
                baseMono = anchorMono;
                baseUncertainty = anchorUncertainty;
                endSample = stoppedSample;
                if (endSample == null) {
                    throw new IllegalStateException("Missing capture stop boundary.");
                }
            }

            long endMono = endSample.monotonic;
            ClockSample begin = new ClockSample(baseWall, baseMono, baseUncertainty);
            boolean wallStable = wallDriftNs(begin, endSample) <= wallToleranceNs(begin, endSample);

            List<CapturedExchange> complete = snapshot.stream()
                    .filter(item -> item.response != null && item.endMono >= item.startMono)
                    .sorted(Comparator.comparingLong(item -> item.startMono))
                    .toList();
            int invalidIntervals = snapshot.size() - incomplete - complete.size();
            int totalOverflows = overflows + invalidIntervals;

            byte[] harBytes = buildHar(complete, baseWall, baseMono);
            byte[] sidecarBytes = buildSidecar(
                    harBytes, complete, startMono, endMono, baseWall, baseMono,
                    baseUncertainty, incomplete, orphanCount, totalOverflows, wallStable
            );

            if (harBytes.length > MAX_HAR_BYTES || sidecarBytes.length > MAX_SIDECAR_BYTES) {
                throw new IllegalArgumentException(
                        "Export exceeds SRF size ceiling. Capture a smaller session."
                );
            }
            Files.createDirectories(harPath.getParent());
            Files.write(harPath, harBytes, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
            Files.write(sidecarPath, sidecarBytes, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
            Files.write(
                    publicKeyPath,
                    keyPair.getPublic().getEncoded(),
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING
            );

            synchronized (lock) {
                exchanges.clear();
                hasSession = false;
                capturing = false;
                retainedBytes = 0;
                sessionId = null;
                clockDomainId = null;
            }
        }

        private byte[] buildHar(
                List<CapturedExchange> records, Instant baseWall, long baseMono
        ) {
            List<Object> entries = new ArrayList<>();
            for (CapturedExchange item : records) {
                long durationNs = item.endMono - item.startMono;
                long durationMs = durationNs / 1_000_000L;
                String started = wallTime(baseWall, baseMono, item.startMono);
                entries.add(harEntry(item, started, durationMs));
            }
            Map<String, Object> log = map(
                    "version", "1.2",
                    "creator", map("name", "SRF Burp Clock Capture Experimental", "version", VERSION),
                    "pages", List.of(),
                    "entries", entries
            );
            return CanonicalJson.bytes(map("log", log));
        }

        private Map<String, Object> harEntry(
                CapturedExchange exchange, String started, long durationMs
        ) {
            RequestSnapshot request = exchange.request;
            ResponseSnapshot response = exchange.response;
            Map<String, Object> requestObject = map(
                    "method", request.method,
                    "url", request.url,
                    "httpVersion", request.version,
                    "headers", headerObjects(request.headers),
                    "cookies", List.of(),
                    "queryString", List.of(),
                    "headersSize", request.headersSize,
                    "bodySize", request.body.length
            );
            if (request.body.length > 0) {
                requestObject.put(
                        "postData",
                        map(
                                "mimeType", mimeType(request.headers),
                                "text", Base64.getEncoder().encodeToString(request.body),
                                "encoding", "base64"
                        )
                );
            }

            Map<String, Object> content = map(
                    "size", response.body.length,
                    "mimeType", mimeType(response.headers),
                    "text", Base64.getEncoder().encodeToString(response.body),
                    "encoding", "base64"
            );
            Map<String, Object> responseObject = map(
                    "status", response.status,
                    "statusText", response.reason,
                    "httpVersion", response.version,
                    "headers", headerObjects(response.headers),
                    "cookies", List.of(),
                    "redirectURL", headerValue(response.headers, "Location"),
                    "headersSize", response.headersSize,
                    "bodySize", response.body.length,
                    "content", content
            );
            return map(
                    "startedDateTime", started,
                    "time", durationMs,
                    "request", requestObject,
                    "response", responseObject,
                    "cache", map(),
                    "timings", map()
            );
        }

        private byte[] buildSidecar(
                byte[] harBytes,
                List<CapturedExchange> records,
                long startMono,
                long endMono,
                Instant baseWall,
                long baseMono,
                long baseUncertainty,
                int incomplete,
                int orphanCount,
                int overflows,
                boolean wallStable
        ) throws GeneralSecurityException {
            List<Object> entryMap = new ArrayList<>();
            for (int index = 0; index < records.size(); index++) {
                CapturedExchange item = records.get(index);
                long durationNs = item.endMono - item.startMono;
                entryMap.add(map(
                        "index", index,
                        "event_id", item.eventId,
                        "source_message_id", item.messageId,
                        "clock_domain_id", clockDomainId,
                        "start_monotonic_ns", Long.toString(item.startMono),
                        "end_monotonic_ns", Long.toString(item.endMono),
                        "duration_ns", Long.toString(durationNs),
                        "start_wall_time", wallTime(baseWall, baseMono, item.startMono),
                        "duration_ms", durationNs / 1_000_000L,
                        "complete", true,
                        "timing_semantics", TIMING_SEMANTICS
                ));
            }

            String statusValue = incomplete == 0 && orphanCount == 0 && overflows == 0
                    && wallStable && !records.isEmpty() ? "complete" : "partial";
            Map<String, Object> manifest = map(
                    "schema", "srf.clock-attestation.v1",
                    "producer", map(
                            "id", "srf-burp-clock-capture",
                            "version", VERSION,
                            "api_version", API_VERSION,
                            "profile_id", PROFILE_ID,
                            "profile_version", 1,
                            "key_id", keyId
                    ),
                    "capture", map(
                            "session_id", sessionId,
                            "clock_domain_id", clockDomainId,
                            "clock_kind", "monotonic",
                            "clock_source", "java.lang.System.nanoTime",
                            "clock_scope", "jvm_instance",
                            "anchor_wall_time", formatWall(baseWall),
                            "anchor_monotonic_ns", Long.toString(baseMono),
                            "anchor_uncertainty_ns", Long.toString(baseUncertainty),
                            "start_monotonic_ns", Long.toString(startMono),
                            "end_monotonic_ns", Long.toString(endMono),
                            "status", statusValue,
                            "timing_semantics", TIMING_SEMANTICS,
                            "temporal_capability", "strict_order_only",
                            "overlap_capability", "not_provable",
                            "wall_mapping_status", wallStable ? "stable" : "unstable",
                            "incomplete_count", incomplete,
                            "orphan_response_count", orphanCount,
                            "overflow_count", overflows
                    ),
                    "artifact", map(
                            "format_profile", "HAR 1.2",
                            "sha256", hex(sha256(harBytes)),
                            "size_bytes", harBytes.length,
                            "entry_count", records.size()
                    ),
                    "entries", entryMap
            );

            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(keyPair.getPrivate());
            signer.update(CanonicalJson.bytes(manifest));
            String signature = Base64.getEncoder().encodeToString(signer.sign());

            Map<String, Object> document = new LinkedHashMap<>(manifest);
            document.put("signature", map(
                    "algorithm", "Ed25519",
                    "key_id", keyId,
                    "value", signature
            ));
            return CanonicalJson.bytes(document);
        }

        private void confirmDiscard() {
            if (!hasSession) {
                return;
            }
            int answer = JOptionPane.showConfirmDialog(
                    panel, "Discard the current capture and all in-memory messages?",
                    "Discard capture", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE
            );
            if (answer == JOptionPane.YES_OPTION) {
                synchronized (lock) {
                    exchanges.clear();
                    hasSession = false;
                    capturing = false;
                    retainedBytes = 0;
                    orphanResponses = 0;
                    overflowCount = 0;
                    sessionId = null;
                    clockDomainId = null;
                }
                refreshStatus();
            }
        }

        private void refreshStatus() {
            int total;
            int pending;
            int orphan;
            int overflow;
            boolean active;
            String clockText;
            synchronized (lock) {
                total = exchanges.size();
                pending = (int) exchanges.values().stream()
                        .filter(item -> item.response == null).count();
                orphan = orphanResponses;
                overflow = overflowCount;
                active = capturing;
                if (hasSession && stoppedSample != null) {
                    ClockSample begin = new ClockSample(anchorWall, anchorMono, anchorUncertainty);
                    long drift = wallDriftNs(begin, stoppedSample);
                    long tolerance = wallToleranceNs(begin, stoppedSample);
                    clockText = "Clock check: " + (drift <= tolerance ? "stable" : "unstable")
                            + " | drift ns: " + drift + " | tolerance ns: " + tolerance;
                } else {
                    clockText = "Clock check: " + (active ? "pending stop" : "not sampled");
                }
            }
            String text = !hasSession
                    ? "Idle — capture is disabled. Key fingerprint: " + keyId
                    : (active ? "Capturing" : "Stopped")
                    + " | captured requests: " + total
                    + " | pending responses: " + pending
                    + " | orphan responses: " + orphan
                    + " | bounded-resource skips: " + overflow
                    + " | key: " + keyId;
            SwingUtilities.invokeLater(() -> {
                status.setText(text);
                clockStatus.setText(clockText);
                startButton.setEnabled(!hasSession);
                stopButton.setEnabled(hasSession && capturing);
                exportButton.setEnabled(hasSession && !capturing);
                discardButton.setEnabled(hasSession);
            });
        }

        private void showMessage(String message) {
            JOptionPane.showMessageDialog(panel, message, "SRF Clock Capture", JOptionPane.INFORMATION_MESSAGE);
        }

        private static long wallDriftNs(ClockSample begin, ClockSample end) {
            try {
                long wallDelta = Math.multiplyExact(
                        Math.subtractExact(end.wall.toEpochMilli(), begin.wall.toEpochMilli()),
                        1_000_000L
                );
                long monoDelta = Math.subtractExact(end.monotonic, begin.monotonic);
                long difference = Math.subtractExact(wallDelta, monoDelta);
                return difference == Long.MIN_VALUE ? Long.MAX_VALUE : Math.abs(difference);
            } catch (ArithmeticException exception) {
                return Long.MAX_VALUE;
            }
        }

        private static long wallToleranceNs(ClockSample begin, ClockSample end) {
            return begin.uncertainty + end.uncertainty + 5_000_000L;
        }

        private static ClockSample sampleClock() {
            long before = System.nanoTime();
            Instant wall = Instant.now();
            long after = System.nanoTime();
            long midpoint = before + (after - before) / 2;
            long uncertainty = (after - before + 1) / 2 + 1_000_000L;
            return new ClockSample(Instant.ofEpochMilli(wall.toEpochMilli()), midpoint, uncertainty);
        }

        private static String wallTime(Instant baseWall, long baseMono, long eventMono) {
            long delta = eventMono - baseMono;
            long epochMillis = baseWall.toEpochMilli() + delta / 1_000_000L;
            return HAR_TIME.format(Instant.ofEpochMilli(epochMillis));
        }

        private static String formatWall(Instant wall) {
            return HAR_TIME.format(Instant.ofEpochMilli(wall.toEpochMilli()));
        }

        private static List<Object> headerObjects(List<HeaderValue> headers) {
            List<Object> values = new ArrayList<>();
            for (HeaderValue header : headers) {
                values.add(map("name", header.name, "value", header.value));
            }
            return values;
        }

        private static String mimeType(List<HeaderValue> headers) {
            String value = headerValue(headers, "Content-Type");
            return value.isBlank() ? "application/octet-stream" : value;
        }

        private static String headerValue(List<HeaderValue> headers, String name) {
            for (HeaderValue header : headers) {
                if (header.name.equalsIgnoreCase(name)) {
                    return header.value;
                }
            }
            return "";
        }

        private static Map<String, Object> map(Object... pairs) {
            Map<String, Object> result = new LinkedHashMap<>();
            for (int index = 0; index < pairs.length; index += 2) {
                result.put((String) pairs[index], pairs[index + 1]);
            }
            return result;
        }

        private static byte[] sha256(byte[] input) throws GeneralSecurityException {
            return MessageDigest.getInstance("SHA-256").digest(input);
        }

        private static String hex(byte[] input) {
            StringBuilder output = new StringBuilder(input.length * 2);
            for (byte value : input) {
                output.append(Character.forDigit((value >>> 4) & 0xF, 16));
                output.append(Character.forDigit(value & 0xF, 16));
            }
            return output.toString();
        }

        private record ClockSample(Instant wall, long monotonic, long uncertainty) {
        }

        private record HeaderValue(String name, String value) {
        }

        private record RequestSnapshot(
                String method, String url, String version, List<HeaderValue> headers,
                byte[] body, int headersSize, int rawBytes
        ) {
            private static RequestSnapshot from(InterceptedRequest request) {
                int rawBytes = request.toByteArray().length();
                int bodyLength = request.body().length();
                if (rawBytes > MAX_MESSAGE_BYTES || bodyLength > MAX_BODY_BYTES
                        || request.url() == null || request.url().length() > MAX_URL_CHARS) {
                    throw new IllegalArgumentException("Request capture limit");
                }
                List<HeaderValue> headers = snapshotHeaders(request.headers());
                return new RequestSnapshot(
                        safe(request.method()), request.url(), safe(request.httpVersion()),
                        headers, request.body().getBytes(),
                        Math.max(-1, rawBytes - bodyLength), rawBytes
                );
            }
        }

        private record ResponseSnapshot(
                int status, String reason, String version, List<HeaderValue> headers,
                byte[] body, int headersSize, int rawBytes
        ) {
            private static ResponseSnapshot from(InterceptedResponse response) {
                int rawBytes = response.toByteArray().length();
                int bodyLength = response.body().length();
                if (rawBytes > MAX_MESSAGE_BYTES || bodyLength > MAX_BODY_BYTES) {
                    throw new IllegalArgumentException("Response capture limit");
                }
                List<HeaderValue> headers = snapshotHeaders(response.headers());
                return new ResponseSnapshot(
                        response.statusCode(), safe(response.reasonPhrase()),
                        safe(response.httpVersion()), headers, response.body().getBytes(),
                        Math.max(-1, rawBytes - bodyLength), rawBytes
                );
            }
        }

        private static List<HeaderValue> snapshotHeaders(List<HttpHeader> source) {
            if (source.size() > MAX_HEADERS) {
                throw new IllegalArgumentException("Header count limit");
            }
            List<HeaderValue> result = new ArrayList<>();
            for (HttpHeader header : source) {
                String name = safe(header.name());
                String value = safe(header.value());
                if (name.length() > MAX_HEADER_CHARS || value.length() > MAX_HEADER_CHARS) {
                    throw new IllegalArgumentException("Header size limit");
                }
                result.add(new HeaderValue(name, value));
            }
            return List.copyOf(result);
        }

        private static String safe(String value) {
            return value == null ? "" : value;
        }

        private static final class CapturedExchange {
            private final int messageId;
            private final String eventId;
            private final long startMono;
            private final RequestSnapshot request;
            private ResponseSnapshot response;
            private long endMono;

            private CapturedExchange(
                    int messageId, String eventId, long startMono, RequestSnapshot request
            ) {
                this.messageId = messageId;
                this.eventId = eventId;
                this.startMono = startMono;
                this.request = request;
            }
        }
    }
}
