package com.jproxy.server.threat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

public final class ThreatStore {
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    static final int TAIL_READ_BLOCK_SIZE_BYTES = 8 * 1024;

    private final Path threatsFile;
    private final int maxRotatedBackups;

    public ThreatStore(Path threatsFile) {
        this(threatsFile, 0);
    }

    public ThreatStore(Path threatsFile, int maxRotatedBackups) {
        this.threatsFile = threatsFile;
        this.maxRotatedBackups = Math.max(0, maxRotatedBackups);
    }

    public List<String> readRecent(int limit) {
        if (limit <= 0) {
            return List.of();
        }

        List<RankedThreatLine> candidates = new ArrayList<>(Math.min(limit * 2, 64));
        int generation = 0;
        for (Path file : candidateFiles()) {
            List<String> tail = readTailNonEmptyLines(file, limit);
            for (int rankInGeneration = 0; rankInGeneration < tail.size(); rankInGeneration++) {
                String line = tail.get(rankInGeneration);
                candidates.add(new RankedThreatLine(
                        line,
                        parseTimestamp(line),
                        generation,
                        rankInGeneration
                ));
            }
            generation++;
        }

        candidates.sort(Comparator
                .comparing(RankedThreatLine::timestamp, Comparator.nullsLast(Comparator.reverseOrder()))
                .thenComparingInt(RankedThreatLine::generation)
                .thenComparingInt(RankedThreatLine::rankInGeneration));

        List<String> result = new ArrayList<>(Math.min(limit, candidates.size()));
        for (int i = 0; i < candidates.size() && result.size() < limit; i++) {
            result.add(candidates.get(i).jsonLine());
        }
        return result;
    }

    public String asJsonArray(List<String> jsonLines) {
        return "[" + String.join(",", jsonLines) + "]";
    }

    private List<Path> candidateFiles() {
        List<Path> files = new ArrayList<>(1 + maxRotatedBackups);
        files.add(threatsFile);

        Path parent = threatsFile.getParent();
        String fileName = threatsFile.getFileName().toString();
        for (int i = 1; i <= maxRotatedBackups; i++) {
            Path rotated = parent == null
                    ? Path.of(fileName + "." + i)
                    : parent.resolve(fileName + "." + i);
            files.add(rotated);
        }
        return files;
    }

    private static List<String> readTailNonEmptyLines(Path file, int limit) {
        if (limit <= 0 || !Files.exists(file)) {
            return List.of();
        }

        List<String> result = new ArrayList<>(Math.min(limit, 16));
        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "r")) {
            long pointer = raf.length();
            if (pointer <= 0) {
                return List.of();
            }

            // Walk backward in fixed-size blocks to avoid one seek/read syscall per byte.
            ByteArrayOutputStream reversedLine = new ByteArrayOutputStream(256);
            byte[] block = new byte[TAIL_READ_BLOCK_SIZE_BYTES];
            while (pointer > 0 && result.size() < limit) {
                int bytesToRead = (int) Math.min(block.length, pointer);
                long blockStart = pointer - bytesToRead;
                raf.seek(blockStart);
                raf.readFully(block, 0, bytesToRead);

                for (int i = bytesToRead - 1; i >= 0 && result.size() < limit; i--) {
                    int b = block[i] & 0xFF;
                    if (b == '\n') {
                        appendDecodedLine(result, reversedLine);
                    } else if (b != '\r') {
                        reversedLine.write(b);
                    }
                }
                pointer = blockStart;
            }
            if (result.size() < limit) {
                appendDecodedLine(result, reversedLine);
            }
        } catch (IOException ignored) {
            return List.of();
        }
        return result;
    }

    private static void appendDecodedLine(List<String> output, ByteArrayOutputStream reversedLine) {
        if (reversedLine.size() == 0) {
            return;
        }

        // Bytes were collected in reverse order while scanning backward.
        // Reversing them restores the exact original byte stream of the line,
        // so UTF-8 multibyte sequences remain valid (not ASCII-only).
        byte[] bytes = reversedLine.toByteArray();
        for (int i = 0, j = bytes.length - 1; i < j; i++, j--) {
            byte tmp = bytes[i];
            bytes[i] = bytes[j];
            bytes[j] = tmp;
        }

        String line = new String(bytes, StandardCharsets.UTF_8).trim();
        if (!line.isEmpty()) {
            output.add(line);
        }
        reversedLine.reset();
    }

    private static Instant parseTimestamp(String jsonLine) {
        try {
            JsonNode root = OBJECT_MAPPER.readTree(jsonLine);
            JsonNode timestampNode = root.get("timestamp");
            if (timestampNode == null || !timestampNode.isTextual()) {
                return null;
            }
            return Instant.parse(timestampNode.asText());
        } catch (Exception ignored) {
            return null;
        }
    }

    private record RankedThreatLine(
            String jsonLine,
            Instant timestamp,
            int generation,
            int rankInGeneration
    ) {
    }
}
