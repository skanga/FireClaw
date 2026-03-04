package com.jproxy.server.util;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class Utf8ChunkDecoder {
    private static final byte[] EMPTY = new byte[0];

    private byte[] carry = EMPTY;

    /**
     * Decodes a byte chunk while preserving incomplete trailing UTF-8 bytes for the next call.
     *
     * @param bytes source buffer
     * @param offset start offset in {@code bytes}
     * @param length byte count from {@code offset}
     * @return decoded text for complete UTF-8 code points only
     */
    public String decode(byte[] bytes, int offset, int length) {
        if (bytes == null || length <= 0) {
            return "";
        }

        int safeOffset = Math.max(0, offset);
        int available = bytes.length - safeOffset;
        int safeLength = Math.min(length, Math.max(0, available));
        if (safeLength <= 0) {
            return "";
        }

        byte[] merged = new byte[carry.length + safeLength];
        if (carry.length > 0) {
            System.arraycopy(carry, 0, merged, 0, carry.length);
        }
        System.arraycopy(bytes, safeOffset, merged, carry.length, safeLength);

        int prefixLength = utf8CompletePrefixLength(merged, merged.length);
        String decoded = prefixLength == 0
                ? ""
                : new String(merged, 0, prefixLength, StandardCharsets.UTF_8);

        int remaining = merged.length - prefixLength;
        carry = remaining == 0 ? EMPTY : Arrays.copyOfRange(merged, prefixLength, merged.length);
        return decoded;
    }

    /**
     * Flushes any remaining complete UTF-8 bytes and clears decoder state.
     *
     * @return decoded trailing text, or an empty string when no complete bytes remain
     */
    public String finish() {
        if (carry.length == 0) {
            return "";
        }
        int prefixLength = utf8CompletePrefixLength(carry, carry.length);
        String decoded = prefixLength == 0
                ? ""
                : new String(carry, 0, prefixLength, StandardCharsets.UTF_8);
        carry = EMPTY;
        return decoded;
    }

    /**
     * Computes the largest prefix length that contains only complete UTF-8 code points.
     *
     * @param bytes source buffer
     * @param length number of bytes to evaluate
     * @return safe prefix length for decoding
     */
    static int utf8CompletePrefixLength(byte[] bytes, int length) {
        if (bytes == null || length <= 0) {
            return 0;
        }

        int safeLength = Math.min(length, bytes.length);
        if (safeLength <= 0) {
            return 0;
        }

        int index = safeLength - 1;
        int trailingContinuation = 0;
        while (index >= 0 && trailingContinuation < 3 && isContinuationByte(bytes[index])) {
            trailingContinuation++;
            index--;
        }

        if (index < 0) {
            return safeLength - trailingContinuation;
        }

        int expectedContinuation = expectedContinuationCount(bytes[index] & 0xFF);
        if (expectedContinuation == 0) {
            return safeLength;
        }
        if (trailingContinuation < expectedContinuation) {
            return index;
        }
        return safeLength;
    }

    /**
     * Returns whether a byte is a UTF-8 continuation byte ({@code 10xxxxxx}).
     *
     * @param value byte to test
     * @return {@code true} when continuation
     */
    private static boolean isContinuationByte(byte value) {
        return (value & 0b1100_0000) == 0b1000_0000;
    }

    /**
     * Returns expected continuation byte count for a valid UTF-8 lead byte.
     *
     * @param leadByte unsigned lead byte value
     * @return expected continuation count, or 0 when byte is not a multibyte lead
     */
    private static int expectedContinuationCount(int leadByte) {
        if (leadByte >= 0xC2 && leadByte <= 0xDF) {
            return 1;
        }
        if (leadByte >= 0xE0 && leadByte <= 0xEF) {
            return 2;
        }
        if (leadByte >= 0xF0 && leadByte <= 0xF4) {
            return 3;
        }
        return 0;
    }
}
