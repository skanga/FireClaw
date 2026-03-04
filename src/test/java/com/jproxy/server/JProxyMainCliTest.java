package com.jproxy.server;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JProxyMainCliTest {
    @TempDir
    Path tempDir;

    @Test
    void statusClearsStalePidFile() throws Exception {
        Path logDir = tempDir.resolve("logs");
        Files.createDirectories(logDir);
        Path pidFile = logDir.resolve("monitor.pid");
        Files.writeString(pidFile, "999999", StandardCharsets.UTF_8);

        Path configFile = writeConfig(logDir);
        ExecutionResult result = execute("status", "--config", configFile.toString());

        assertEquals(0, result.exitCode());
        String output = result.output();
        assertTrue(output.contains("JProxy: STOPPED"));
        assertFalse(Files.exists(pidFile));
    }

    @Test
    void threatsRespectsLimit() throws Exception {
        Path logDir = tempDir.resolve("logs");
        Files.createDirectories(logDir);
        Files.writeString(logDir.resolve("threats.jsonl"), """
                {"pattern":"one","timestamp":"2026-01-01T00:00:00Z"}
                {"pattern":"two","timestamp":"2026-01-01T00:00:01Z"}
                {"pattern":"three","timestamp":"2026-01-01T00:00:02Z"}
                """, StandardCharsets.UTF_8);

        Path configFile = writeConfig(logDir);
        ExecutionResult result = execute("threats", "--config", configFile.toString(), "--limit", "2");

        assertEquals(0, result.exitCode());
        String output = result.output().trim();
        assertTrue(output.startsWith("["));
        assertTrue(output.endsWith("]"));
        assertTrue(output.contains("\"three\""));
        assertTrue(output.contains("\"two\""));
        assertFalse(output.contains("\"one\""));
    }

    @Test
    void stopCommandStopsRunningMonitorProcess() throws Exception {
        Path logDir = tempDir.resolve("logs");
        Files.createDirectories(logDir);
        Path configFile = writeConfig(logDir);

        Process monitor = launchMonitorProcess(configFile);
        try {
            Path pidFile = logDir.resolve("monitor.pid");
            assertTrue(waitFor(() -> Files.exists(pidFile), 5_000));

            ExecutionResult stopResult = execute("stop", "--config", configFile.toString());
            assertEquals(0, stopResult.exitCode());
            assertTrue(stopResult.output().contains("Stopped."));
            assertTrue(waitFor(() -> !monitor.isAlive(), 5_000));
        } finally {
            if (monitor.isAlive()) {
                monitor.destroyForcibly();
                monitor.waitFor(5, TimeUnit.SECONDS);
            }
        }
    }

    private ExecutionResult execute(String... args) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PrintStream originalOut = System.out;
        PrintStream originalErr = System.err;
        try (PrintStream capture = new PrintStream(out, true, StandardCharsets.UTF_8)) {
            System.setOut(capture);
            System.setErr(capture);
            int exitCode = new CommandLine(new JProxyMain()).execute(args);
            capture.flush();
            return new ExecutionResult(exitCode, out.toString(StandardCharsets.UTF_8));
        } finally {
            System.setOut(originalOut);
            System.setErr(originalErr);
        }
    }

    private Path writeConfig(Path logDir) throws Exception {
        Path configFile = tempDir.resolve("config.json");
        String escapedLogDir = logDir.toString().replace("\\", "\\\\");
        Files.writeString(configFile, """
                {
                  "log_dir": "%s",
                  "enable_http_proxy": false,
                  "enable_gateway_proxy": false,
                  "enable_ssh_watcher": false
                }
                """.formatted(escapedLogDir), StandardCharsets.UTF_8);
        return configFile;
    }

    private static Process launchMonitorProcess(Path configFile) throws Exception {
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = System.getProperty("java.class.path");
        List<String> command = new ArrayList<>();
        command.add(javaBin);
        command.add("-cp");
        command.add(classpath);
        command.add(JProxyMain.class.getName());
        command.add("start");
        command.add("--config");
        command.add(configFile.toString());
        return new ProcessBuilder(command).start();
    }

    private static boolean waitFor(Check check, long timeoutMillis) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMillis;
        while (System.currentTimeMillis() < deadline) {
            if (check.get()) {
                return true;
            }
            Thread.sleep(50);
        }
        return check.get();
    }

    private record ExecutionResult(int exitCode, String output) {
    }

    @FunctionalInterface
    private interface Check {
        boolean get() throws Exception;
    }
}
