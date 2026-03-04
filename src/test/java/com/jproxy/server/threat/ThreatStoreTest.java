package com.jproxy.server.threat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ThreatStoreTest {
    @TempDir
    Path tempDir;

    @Test
    void usesChunkedBackwardReadBlockSize() {
        assertEquals(8 * 1024, ThreatStore.TAIL_READ_BLOCK_SIZE_BYTES);
    }

    @Test
    void readsRecentThreatsInReverseOrderWithLimit() throws Exception {
        Path file = tempDir.resolve("threats.jsonl");
        Files.writeString(file, """
                {"pattern":"one","timestamp":"2026-01-01T00:00:00Z"}
                {"pattern":"two","timestamp":"2026-01-01T00:00:01Z"}
                {"pattern":"three","timestamp":"2026-01-01T00:00:02Z"}
                """, StandardCharsets.UTF_8);

        ThreatStore store = new ThreatStore(file);
        List<String> recent = store.readRecent(2);

        assertEquals(2, recent.size());
        assertTrue(recent.get(0).contains("\"three\""));
        assertTrue(recent.get(1).contains("\"two\""));
    }

    @Test
    void rendersJsonArrayFromJsonLines() {
        ThreatStore store = new ThreatStore(tempDir.resolve("threats.jsonl"));
        String json = store.asJsonArray(List.of("{\"a\":1}", "{\"a\":2}"));
        assertEquals("[{\"a\":1},{\"a\":2}]", json);
    }

    @Test
    void readsAcrossRotatedThreatFilesWithBoundedBackups() throws Exception {
        Path base = tempDir.resolve("threats.jsonl");
        Files.writeString(base, """
                {"pattern":"newest","timestamp":"2026-01-01T00:00:03Z"}
                """, StandardCharsets.UTF_8);
        Files.writeString(tempDir.resolve("threats.jsonl.1"), """
                {"pattern":"older-1","timestamp":"2026-01-01T00:00:02Z"}
                {"pattern":"older-2","timestamp":"2026-01-01T00:00:01Z"}
                """, StandardCharsets.UTF_8);
        Files.writeString(tempDir.resolve("threats.jsonl.2"), """
                {"pattern":"oldest","timestamp":"2026-01-01T00:00:00Z"}
                """, StandardCharsets.UTF_8);

        ThreatStore store = new ThreatStore(base, 2);
        List<String> recent = store.readRecent(4);

        assertEquals(4, recent.size());
        assertTrue(recent.get(0).contains("\"newest\""));
        assertTrue(recent.get(1).contains("\"older-1\""));
        assertTrue(recent.get(2).contains("\"older-2\""));
        assertTrue(recent.get(3).contains("\"oldest\""));
    }

    @Test
    void sortsRecentThreatsByTimestampAcrossFiles() throws Exception {
        Path base = tempDir.resolve("threats.jsonl");
        Files.writeString(base, """
                {"pattern":"base-older","timestamp":"2026-01-01T00:00:00Z"}
                {"pattern":"base-newer","timestamp":"2026-01-01T00:00:02Z"}
                """, StandardCharsets.UTF_8);
        Files.writeString(tempDir.resolve("threats.jsonl.1"), """
                {"pattern":"rotated-newest","timestamp":"2026-01-01T00:00:04Z"}
                {"pattern":"rotated-mid","timestamp":"2026-01-01T00:00:01Z"}
                """, StandardCharsets.UTF_8);

        ThreatStore store = new ThreatStore(base, 1);
        List<String> recent = store.readRecent(4);

        assertEquals(4, recent.size());
        assertTrue(recent.get(0).contains("\"rotated-newest\""));
        assertTrue(recent.get(1).contains("\"base-newer\""));
        assertTrue(recent.get(2).contains("\"rotated-mid\""));
        assertTrue(recent.get(3).contains("\"base-older\""));
    }

    @Test
    void ignoresRotatedFilesBeyondConfiguredBackupCount() throws Exception {
        Path base = tempDir.resolve("threats.jsonl");
        Files.writeString(base, """
                {"pattern":"newest","timestamp":"2026-01-01T00:00:02Z"}
                """, StandardCharsets.UTF_8);
        Files.writeString(tempDir.resolve("threats.jsonl.1"), """
                {"pattern":"older","timestamp":"2026-01-01T00:00:01Z"}
                """, StandardCharsets.UTF_8);
        Files.writeString(tempDir.resolve("threats.jsonl.2"), """
                {"pattern":"too-old","timestamp":"2026-01-01T00:00:00Z"}
                """, StandardCharsets.UTF_8);

        ThreatStore store = new ThreatStore(base, 1);
        List<String> recent = store.readRecent(5);

        assertEquals(2, recent.size());
        assertTrue(recent.get(0).contains("\"newest\""));
        assertTrue(recent.get(1).contains("\"older\""));
    }

    @Test
    void preservesUtf8ContentWhenReadingTail() throws Exception {
        Path file = tempDir.resolve("threats.jsonl");
        String nonAsciiPattern = "caf\u00E9-\uD83D\uDE00";
        Files.writeString(file, """
                {"pattern":"ascii","timestamp":"2026-01-01T00:00:00Z"}
                {"pattern":"%s","timestamp":"2026-01-01T00:00:01Z"}
                """.formatted(nonAsciiPattern), StandardCharsets.UTF_8);

        ThreatStore store = new ThreatStore(file);
        List<String> recent = store.readRecent(1);

        assertEquals(1, recent.size());
        assertTrue(recent.get(0).contains("\"" + nonAsciiPattern + "\""), () -> "line=" + recent.get(0));
    }

    @Test
    void readsLongUtf8TailLineSpanningMultipleBlocks() throws Exception {
        Path file = tempDir.resolve("threats.jsonl");
        String marker = "caf\u00E9-\uD83D\uDE00-tail";
        String longPattern = marker + "-X".repeat(10_000);
        Files.writeString(file, """
                {"pattern":"older","timestamp":"2026-01-01T00:00:00Z"}
                {"pattern":"%s","timestamp":"2026-01-01T00:00:01Z"}
                """.formatted(longPattern), StandardCharsets.UTF_8);

        ThreatStore store = new ThreatStore(file);
        List<String> recent = store.readRecent(1);

        assertEquals(1, recent.size());
        assertTrue(recent.get(0).contains(marker), () -> "line=" + recent.get(0));
        assertTrue(recent.get(0).contains("\"timestamp\":\"2026-01-01T00:00:01Z\""));
    }
}
