package com.jproxy.server.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UtilityFunctionSplitTest {
    @Test
    void singleLineRemovesLineBreaksAndTrims() {
        assertEquals("hello world", StringUtils.singleLine("  hello\nworld\r "));
    }

    @Test
    void jsonEscapeHandlesQuotesBackslashesAndControlCharacters() {
        assertEquals("\\\"\\\\\\n\\t", StringUtils.jsonEscape("\"\\\n\t"));
    }

    @Test
    void sha256HexMatchesKnownDigest() {
        assertEquals(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                HashUtils.sha256Hex("abc"));
    }

    @Test
    void sleepQuietlyPreservesInterruptStatus() {
        Thread.currentThread().interrupt();
        try {
            ThreadUtils.sleepQuietly(1);
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void is32BitJvmUsesSunArchDataModelProperty() {
        String original = System.getProperty("sun.arch.data.model");
        try {
            System.setProperty("sun.arch.data.model", "32");
            assertTrue(JvmUtils.is32BitJvm());

            System.setProperty("sun.arch.data.model", "64");
            assertFalse(JvmUtils.is32BitJvm());
        } finally {
            if (original == null) {
                System.clearProperty("sun.arch.data.model");
            } else {
                System.setProperty("sun.arch.data.model", original);
            }
        }
    }
}
