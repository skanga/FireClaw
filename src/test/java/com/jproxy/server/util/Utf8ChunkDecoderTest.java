package com.jproxy.server.util;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;

class Utf8ChunkDecoderTest {
    @Test
    void decodesSplitTwoByteCharacterWithoutReplacement() {
        Utf8ChunkDecoder decoder = new Utf8ChunkDecoder();
        byte[] value = "cafe\u00e9".getBytes(StandardCharsets.UTF_8);

        assertEquals("cafe", decoder.decode(value, 0, value.length - 1));
        assertEquals("\u00e9", decoder.decode(value, value.length - 1, 1));
        assertEquals("", decoder.finish());
    }

    @Test
    void decodesSplitFourByteCharacterAcrossChunks() {
        Utf8ChunkDecoder decoder = new Utf8ChunkDecoder();
        byte[] value = "\uD83D\uDE03ok".getBytes(StandardCharsets.UTF_8);

        assertEquals("", decoder.decode(value, 0, 2));
        assertEquals("\uD83D\uDE03ok", decoder.decode(value, 2, value.length - 2));
        assertEquals("", decoder.finish());
    }

    @Test
    void finishDropsIncompleteTrailingCharacter() {
        Utf8ChunkDecoder decoder = new Utf8ChunkDecoder();
        byte[] value = "\u00e9".getBytes(StandardCharsets.UTF_8);

        assertEquals("", decoder.decode(value, 0, 1));
        assertEquals("", decoder.finish());
    }
}
