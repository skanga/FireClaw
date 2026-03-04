package com.jproxy.server.services;

import com.jproxy.server.threat.ThreatLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SshWatcherCoverageTest {
    @TempDir
    Path tempDir;

    @Test
    void startIsIdempotentAndCloseStopsWatcher() throws Exception {
        try (ThreatLogger emitter = new ThreatLogger(tempDir, Duration.ofSeconds(60))) {
            SshWatcher watcher = new SshWatcher(emitter, Duration.ofSeconds(1), Set::of);
            watcher.start();
            watcher.start();

            assertTrue(watcher.isRunning());
            watcher.close();
            assertFalse(watcher.isRunning());
        }
    }

    @Test
    void pollOnceForTestSwallowsReaderExceptions() throws Exception {
        try (ThreatLogger emitter = new ThreatLogger(tempDir, Duration.ofSeconds(60))) {
            SshWatcher watcher = new SshWatcher(
                    emitter,
                    Duration.ofSeconds(1),
                    () -> {
                        throw new IllegalStateException("boom");
                    }
            );

            assertDoesNotThrow(watcher::pollOnceForTest);
            watcher.close();
        }
    }

    @Test
    void readEstablishedSshConnectionsContinuesWhenRunnerReturnsNull() {
        AtomicInteger calls = new AtomicInteger(0);
        SshWatcher.CommandRunner runner = (command, timeout) -> {
            if (calls.incrementAndGet() == 1) {
                return null;
            }
            return SshWatcher.CommandProbeResult.success("""
                    tcp        0      0 10.0.0.10:51500    203.0.113.200:22      ESTABLISHED
                    """);
        };

        Set<String> parsed = SshWatcher.readEstablishedSshConnections(
                List.of(new String[]{"ss", "-tnp"}, new String[]{"netstat", "-tn"}),
                Duration.ofSeconds(1),
                runner
        );

        assertEquals(2, calls.get());
        assertEquals(1, parsed.size());
    }

    @Test
    void readEstablishedSshConnectionsReturnsEmptyWhenAllCommandsFail() {
        SshWatcher.CommandRunner runner = (command, timeout) -> SshWatcher.CommandProbeResult.failed();

        Set<String> parsed = SshWatcher.readEstablishedSshConnections(
                List.of(new String[]{"ss", "-tnp"}, new String[]{"netstat", "-tn"}),
                Duration.ofSeconds(1),
                runner
        );

        assertTrue(parsed.isEmpty());
    }

    @Test
    void runCommandReturnsUnavailableForMissingCommand() {
        SshWatcher.CommandProbeResult result = SshWatcher.runCommand(
                new String[]{"missing-jproxy-command-" + System.nanoTime()},
                Duration.ofSeconds(1)
        );

        assertEquals(SshWatcher.CommandProbeStatus.UNAVAILABLE, result.status());
    }

    @Test
    void runCommandReturnsFailedForNonZeroExitCode() {
        Path javaBin = javaBin();
        SshWatcher.CommandProbeResult result = SshWatcher.runCommand(
                new String[]{javaBin.toString(), "--definitely-invalid-option"},
                Duration.ofSeconds(5)
        );

        assertEquals(SshWatcher.CommandProbeStatus.FAILED, result.status());
    }

    @Test
    void runCommandReturnsFailedOnTimeout() throws Exception {
        Path javaBin = javaBin();
        Path source = tempDir.resolve("SleepForWatcher.java");
        Files.writeString(source, """
                public class SleepForWatcher {
                    public static void main(String[] args) throws Exception {
                        Thread.sleep(5000);
                    }
                }
                """, StandardCharsets.UTF_8);

        SshWatcher.CommandProbeResult result = SshWatcher.runCommand(
                new String[]{javaBin.toString(), source.toString()},
                Duration.ofMillis(100)
        );

        assertEquals(SshWatcher.CommandProbeStatus.FAILED, result.status());
    }

    @Test
    void runCommandReturnsFailedForInvalidCommandArray() {
        SshWatcher.CommandProbeResult result = SshWatcher.runCommand(new String[]{}, Duration.ofSeconds(1));
        assertEquals(SshWatcher.CommandProbeStatus.FAILED, result.status());
    }

    @Test
    void runCommandPreservesInterruptStatusWhenInterrupted() {
        Path javaBin = javaBin();
        Thread.currentThread().interrupt();
        try {
            SshWatcher.CommandProbeResult result = SshWatcher.runCommand(
                    new String[]{javaBin.toString(), "-version"},
                    Duration.ofSeconds(5)
            );
            assertEquals(SshWatcher.CommandProbeStatus.FAILED, result.status());
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void startAfterCloseThrowsRejectedExecutionAndResetsRunningFlag() throws Exception {
        try (ThreatLogger emitter = new ThreatLogger(tempDir, Duration.ofSeconds(60))) {
            SshWatcher watcher = new SshWatcher(emitter, Duration.ofSeconds(1), Set::of);
            watcher.close();

            assertThrows(RejectedExecutionException.class, watcher::start);
            assertFalse(watcher.isRunning());
        }
    }

    @Test
    void pollOnceForTestSwallowsEmitterFailures() throws Exception {
        ThreatLogger emitter = new ThreatLogger(tempDir, Duration.ofSeconds(60));
        emitter.close();

        SshWatcher watcher = new SshWatcher(
                emitter,
                Duration.ofSeconds(1),
                () -> Set.of("ESTAB 10.0.0.10:51500 203.0.113.200:22")
        );
        try {
            assertDoesNotThrow(watcher::pollOnceForTest);
        } finally {
            watcher.close();
        }
    }

    @Test
    void readEstablishedSshConnectionsReturnsEmptyForEmptyCommandList() {
        Set<String> parsed = SshWatcher.readEstablishedSshConnections(
                List.of(),
                Duration.ofSeconds(1),
                (command, timeout) -> SshWatcher.CommandProbeResult.success("unused")
        );

        assertTrue(parsed.isEmpty());
    }

    @Test
    void commandProbeResultSuccessNormalizesNullOutputToEmpty() {
        SshWatcher.CommandProbeResult result = SshWatcher.CommandProbeResult.success(null);

        assertTrue(result.isSuccess());
        assertEquals("", result.output());
    }

    private static Path javaBin() {
        return Path.of(
                System.getProperty("java.home"),
                "bin",
                System.getProperty("os.name", "").toLowerCase().contains("win") ? "java.exe" : "java"
        );
    }
}
