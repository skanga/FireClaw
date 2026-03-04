package com.jproxy.server.services;

import com.jproxy.server.threat.ThreatLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SshWatcherEmitTest {
    @TempDir
    Path tempDir;

    @Test
    void emitsOnlyForNewConnectionsAcrossPolls() throws Exception {
        try (ThreatLogger emitter = new ThreatLogger(tempDir, Duration.ofSeconds(60))) {
            List<Set<String>> polls = List.of(
                    Set.of("ESTAB 10.0.0.10:51500 203.0.113.200:22"),
                    Set.of("ESTAB 10.0.0.10:51500 203.0.113.200:22"),
                    Set.of(
                            "ESTAB 10.0.0.10:51500 203.0.113.200:22",
                            "ESTAB 10.0.0.10:51501 203.0.113.201:22"
                    )
            );
            AtomicInteger idx = new AtomicInteger(0);
            Supplier<Set<String>> reader = () -> polls.get(Math.min(idx.getAndIncrement(), polls.size() - 1));

            SshWatcher watcher = new SshWatcher(emitter, Duration.ofSeconds(10), reader);
            watcher.pollOnceForTest();
            watcher.pollOnceForTest();
            watcher.pollOnceForTest();
            watcher.close();

            List<String> lines = Files.readAllLines(tempDir.resolve("threats.jsonl"));
            assertEquals(2, lines.size());
            assertTrue(lines.stream().allMatch(l -> l.contains("\"protocol\":\"ssh\"")));
            assertTrue(lines.stream().allMatch(l -> l.contains("\"threat_type\":\"SSH_CONNECT\"")));
        }
    }
}
