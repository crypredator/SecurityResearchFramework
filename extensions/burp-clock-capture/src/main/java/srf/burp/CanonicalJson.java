package srf.burp;

import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Map;
import java.util.TreeMap;

/** Deterministic JSON serializer for the sidecar's restricted JCS subset. */
final class CanonicalJson {
    private static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;

    private CanonicalJson() {
    }

    static byte[] bytes(Object value) {
        StringBuilder output = new StringBuilder();
        append(value, output);
        return output.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void append(Object value, StringBuilder output) {
        if (value == null) {
            output.append("null");
        } else if (value instanceof String text) {
            appendString(text, output);
        } else if (value instanceof Boolean flag) {
            output.append(flag ? "true" : "false");
        } else if (value instanceof Byte || value instanceof Short
                || value instanceof Integer || value instanceof Long) {
            long number = ((Number) value).longValue();
            if (number > MAX_SAFE_INTEGER || number < -MAX_SAFE_INTEGER) {
                throw new IllegalArgumentException("Unsafe JSON integer");
            }
            output.append(number);
        } else if (value instanceof Map<?, ?> map) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String key)
                        || !key.chars().allMatch(character -> character < 128)) {
                    throw new IllegalArgumentException("JSON object keys must be ASCII strings");
                }
                sorted.put(key, entry.getValue());
            }
            output.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> entry : sorted.entrySet()) {
                if (!first) {
                    output.append(',');
                }
                first = false;
                appendString(entry.getKey(), output);
                output.append(':');
                append(entry.getValue(), output);
            }
            output.append('}');
        } else if (value instanceof Collection<?> values) {
            output.append('[');
            boolean first = true;
            for (Object item : values) {
                if (!first) {
                    output.append(',');
                }
                first = false;
                append(item, output);
            }
            output.append(']');
        } else {
            throw new IllegalArgumentException("Unsupported JSON value type");
        }
    }

    private static void appendString(String value, StringBuilder output) {
        output.append('"');
        for (int index = 0; index < value.length(); index++) {
            char current = value.charAt(index);
            switch (current) {
                case '"' -> output.append("\\\"");
                case '\\' -> output.append("\\\\");
                case '\b' -> output.append("\\b");
                case '\t' -> output.append("\\t");
                case '\n' -> output.append("\\n");
                case '\f' -> output.append("\\f");
                case '\r' -> output.append("\\r");
                default -> {
                    if (current < 0x20) {
                        output.append("\\u00");
                        output.append(Character.forDigit((current >>> 4) & 0xF, 16));
                        output.append(Character.forDigit(current & 0xF, 16));
                    } else if (Character.isHighSurrogate(current)) {
                        if (index + 1 >= value.length()
                                || !Character.isLowSurrogate(value.charAt(index + 1))) {
                            throw new IllegalArgumentException("Invalid Unicode surrogate");
                        }
                        output.append(current).append(value.charAt(++index));
                    } else if (Character.isLowSurrogate(current)) {
                        throw new IllegalArgumentException("Invalid Unicode surrogate");
                    } else {
                        output.append(current);
                    }
                }
            }
        }
        output.append('"');
    }
}
