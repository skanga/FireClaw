package com.jproxy.server.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Hashing helpers.
 */
public final class HashUtils {
    private HashUtils() {
    }

    /**
     * Computes a SHA-256 digest and returns it as lowercase hex.
     *
     * @param text source text
     * @return hex digest
     */
    public static String sha256Hex(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (Exception e) {
            throw new IllegalStateException("Unable to hash PID metadata", e);
        }
    }
}
