package srf.burp;

import java.nio.charset.StandardCharsets;
import java.lang.reflect.Proxy;
import java.lang.reflect.Method;
import java.lang.reflect.Field;
import java.time.Instant;
import burp.api.montoya.proxy.http.InterceptedResponse;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.LinkedHashMap;
import java.util.Map;

public final class ClockCaptureSelfTest {
    private ClockCaptureSelfTest() {
    }

    public static void main(String[] args) throws Exception {
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("z", 1);
        input.put("a", "line\nquote\"");

        String canonical = new String(CanonicalJson.bytes(input), StandardCharsets.UTF_8);
        if (!canonical.equals("{\"a\":\"line\\nquote\\\"\",\"z\":1}")) {
            throw new IllegalStateException("Canonical JSON self-test failed");
        }

        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] signatureBytes;
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(CanonicalJson.bytes(input));
        signatureBytes = signer.sign();

        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(pair.getPublic());
        verifier.update(CanonicalJson.bytes(input));
        if (!verifier.verify(signatureBytes)) {
            throw new IllegalStateException("Ed25519 self-test failed");
        }

        boolean rejectedUnsafeInteger = false;
        try {
            CanonicalJson.bytes(Map.of("counter", 1L << 60));
        } catch (IllegalArgumentException expected) {
            rejectedUnsafeInteger = true;
        }
        if (!rejectedUnsafeInteger) {
            throw new IllegalStateException("Unsafe integer was not rejected");
        }

        verifyCaptureStop(pair);
        verifyClockDrift();

        System.out.println("CANONICAL_JSON=PASS");
        System.out.println("ED25519_SIGN_VERIFY=PASS");
        System.out.println("UNSAFE_INTEGER_REJECTION=PASS");
    }

    private static Object field(Class<?> owner, Object instance, String name) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(instance);
    }

    private static Method method(Class<?> owner, String name, Class<?>... types) throws Exception {
        Method method = owner.getDeclaredMethod(name, types);
        method.setAccessible(true);
        return method;
    }

    private static void verifyCaptureStop(KeyPair pair) throws Exception {
        Class<?> controller = Class.forName("srf.burp.ClockCaptureExtension$CaptureController");
        var constructor = controller.getDeclaredConstructor(KeyPair.class);
        constructor.setAccessible(true);
        Object instance = constructor.newInstance(pair);
        Method start = method(controller, "startCapture");
        Method stop = method(controller, "stopCapture");
        Method response = method(controller, "captureResponse", InterceptedResponse.class);
        InterceptedResponse orphan = (InterceptedResponse) Proxy.newProxyInstance(
                InterceptedResponse.class.getClassLoader(),
                new Class<?>[]{InterceptedResponse.class},
                (proxy, invoked, args) -> {
                    if (invoked.getName().equals("messageId")) {
                        return 123;
                    }
                    throw new AssertionError("Unexpected callback access: " + invoked.getName());
                }
        );
        start.invoke(instance);
        response.invoke(instance, orphan);
        if (!field(controller, instance, "orphanResponses").equals(1)) {
            throw new IllegalStateException("Active orphan was not counted");
        }
        stop.invoke(instance);
        Object stopped = field(controller, instance, "stoppedSample");
        if (stopped == null) {
            throw new IllegalStateException("Stop clock boundary missing");
        }
        response.invoke(instance, orphan);
        stop.invoke(instance);
        if (!field(controller, instance, "orphanResponses").equals(1)
                || field(controller, instance, "stoppedSample") != stopped
                || !field(controller, instance, "capturing").equals(false)) {
            throw new IllegalStateException("Stopped session mutated");
        }
        System.out.println("CAPTURE_STOP_FREEZE=PASS");
    }

    private static void verifyClockDrift() throws Exception {
        Class<?> controller = Class.forName("srf.burp.ClockCaptureExtension$CaptureController");
        Class<?> sample = Class.forName("srf.burp.ClockCaptureExtension$CaptureController$ClockSample");
        var constructor = sample.getDeclaredConstructor(Instant.class, long.class, long.class);
        constructor.setAccessible(true);
        Object begin = constructor.newInstance(Instant.EPOCH, 0L, 1_000_000L);
        Object stable = constructor.newInstance(Instant.EPOCH.plusMillis(100), 100_000_000L, 1_000_000L);
        Object unstable = constructor.newInstance(Instant.EPOCH.plusMillis(120), 100_000_000L, 1_000_000L);
        Method drift = method(controller, "wallDriftNs", sample, sample);
        Method tolerance = method(controller, "wallToleranceNs", sample, sample);
        long limit = (Long) tolerance.invoke(null, begin, stable);
        if ((Long) drift.invoke(null, begin, stable) > limit
                || (Long) drift.invoke(null, begin, unstable) <= limit) {
            throw new IllegalStateException("Clock drift threshold changed or invalid");
        }
        System.out.println("CLOCK_DRIFT_GUARD=PASS");
    }
}
