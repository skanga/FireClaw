package com.jproxy.server.services;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SshWatcherParseTest {
    @TempDir
    Path tempDir;

    @Test
    void parsesEstablishedSshFromSsOutput() {
        String output = """
                State      Recv-Q Send-Q Local Address:Port Peer Address:Port Process
                ESTAB      0      0      10.0.0.10:51422 203.0.113.10:22 users:(("ssh",pid=123,fd=4))
                ESTAB      0      0      10.0.0.10:51423 203.0.113.11:443 users:(("curl",pid=444,fd=4))
                """;

        Set<String> parsed = SshWatcher.parseSshConnections(output);
        assertEquals(1, parsed.size());
        assertTrue(parsed.iterator().next().contains(":22"));
    }

    @Test
    void parsesEstablishedSshFromNetstatOutput() {
        String output = """
                tcp        0      0 10.0.0.10:51500    203.0.113.200:22      ESTABLISHED
                tcp        0      0 10.0.0.10:51501    203.0.113.200:80      ESTABLISHED
                """;

        Set<String> parsed = SshWatcher.parseSshConnections(output);
        assertEquals(1, parsed.size());
    }

    @Test
    void parsesEstablishedSshFromWindowsNetstatOutput() {
        String output = """
                Proto  Local Address          Foreign Address        State           PID
                TCP    10.0.0.10:51500       203.0.113.200:22       ESTABLISHED     4432
                TCP    10.0.0.10:51501       203.0.113.200:443      ESTABLISHED     5511
                """;

        Set<String> parsed = SshWatcher.parseSshConnections(output);
        assertEquals(1, parsed.size());
        assertTrue(parsed.iterator().next().contains("203.0.113.200:22"));
    }

    @Test
    void doesNotTreatIpOctetContaining22AsSshPort() {
        String output = """
                tcp        0      0 192.168.1.122:51500    203.0.113.200:443      ESTABLISHED
                """;

        Set<String> parsed = SshWatcher.parseSshConnections(output);
        assertTrue(parsed.isEmpty());
    }

    @Test
    void matchesRemotePortOnlyNotLocalPort() {
        String output = """
                tcp        0      0 10.0.0.10:22    203.0.113.200:51500      ESTABLISHED
                """;

        Set<String> parsed = SshWatcher.parseSshConnections(output);
        assertTrue(parsed.isEmpty());
    }

    @Test
    void stopsAfterSuccessfulCommandEvenWhenNoConnectionsFound() {
        AtomicInteger calls = new AtomicInteger(0);
        SshWatcher.CommandRunner runner = (command, timeout) -> {
            calls.incrementAndGet();
            return SshWatcher.CommandProbeResult.success("""
                    State      Recv-Q Send-Q Local Address:Port Peer Address:Port Process
                    """);
        };

        Set<String> parsed = SshWatcher.readEstablishedSshConnections(
                List.of(
                        new String[]{"ss", "-tnp"},
                        new String[]{"netstat", "-tn"}
                ),
                Duration.ofSeconds(1),
                runner
        );

        assertTrue(parsed.isEmpty());
        assertEquals(1, calls.get(), "should not execute fallback commands when primary command succeeded");
    }

    @Test
    void fallsBackOnlyWhenCommandUnavailableOrFailed() {
        AtomicInteger calls = new AtomicInteger(0);
        SshWatcher.CommandRunner runner = (command, timeout) -> {
            int call = calls.incrementAndGet();
            if (call == 1) {
                return SshWatcher.CommandProbeResult.unavailable();
            }
            if (call == 2) {
                return SshWatcher.CommandProbeResult.failed();
            }
            return SshWatcher.CommandProbeResult.success("""
                    tcp        0      0 10.0.0.10:51500    203.0.113.200:22      ESTABLISHED
                    """);
        };

        Set<String> parsed = SshWatcher.readEstablishedSshConnections(
                List.of(
                        new String[]{"ss", "-tnp"},
                        new String[]{"netstat", "-tn"},
                        new String[]{"netstat", "-ano"}
                ),
                Duration.ofSeconds(1),
                runner
        );

        assertEquals(1, parsed.size());
        assertEquals(3, calls.get());
    }

    @Test
    void runCommandDrainsLargeStdoutWithoutDeadlock() throws Exception {
        Path script = tempDir.resolve("LargeSshOutput.java");
        Files.writeString(script, """
                public class LargeSshOutput {
                    public static void main(String[] args) {
                        for (int i = 0; i < 50000; i++) {
                            System.out.println("tcp 0 0 10.0.0.10:51" + (500 + (i % 400)) + " 203.0.113.200:22 ESTABLISHED");
                        }
                    }
                }
                """);

        Path javaBin = Path.of(
                System.getProperty("java.home"),
                "bin",
                System.getProperty("os.name", "").toLowerCase().contains("win") ? "java.exe" : "java"
        );
        SshWatcher.CommandProbeResult result = SshWatcher.runCommand(
                new String[]{javaBin.toString(), script.toString()},
                Duration.ofSeconds(12)
        );

        assertTrue(result.isSuccess(), "large-output command should complete when stdout is drained concurrently");
        assertFalse(SshWatcher.parseSshConnections(result.output()).isEmpty());
    }
}
