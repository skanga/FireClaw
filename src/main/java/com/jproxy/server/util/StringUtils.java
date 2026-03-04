package com.jproxy.server.util;

/**
 * String helpers used by multiple runtime components.
 */
public final class StringUtils {
    private StringUtils() {
    }

    /**
     * Replaces CR/LF characters with spaces and trims leading/trailing whitespace.
     *
     * @param value source text
     * @return single-line text
     */
    public static String singleLine(String value) {
        return value.replace('\r', ' ').replace('\n', ' ').trim();
    }

    /**
     * Escapes a string for safe inclusion in JSON string values.
     *
     * @param value source text
     * @return escaped JSON text without surrounding quotes
     */
    public static String jsonEscape(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder escaped = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> escaped.append("\\\"");
                case '\\' -> escaped.append("\\\\");
                case '\b' -> escaped.append("\\b");
                case '\f' -> escaped.append("\\f");
                case '\n' -> escaped.append("\\n");
                case '\r' -> escaped.append("\\r");
                case '\t' -> escaped.append("\\t");
                default -> {
                    if (c < 0x20) {
                        escaped.append(String.format("\\u%04x", (int) c));
                    } else {
                        escaped.append(c);
                    }
                }
            }
        }
        return escaped.toString();
    }
}
