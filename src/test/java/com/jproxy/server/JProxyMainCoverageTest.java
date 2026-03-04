package com.jproxy.server;

import com.jproxy.server.config.ConfigData;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JProxyMainCoverageTest {
    @TempDir
    Path tempDir;

    @Test
    void rootCommandWithoutArgsPrintsUsage() throws Exception {
        ExecutionResult result = execute();

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Usage: jproxy"));
    }

    @Test
    void stopPrintsNotRunningWhenNoMonitorIsActive() throws Exception {
        Path logDir = tempDir.resolve("logs");
        Files.createDirectories(logDir);
        Path configFile = writeConfig(logDir);

        ExecutionResult result = execute("stop", "--config", configFile.toString());

        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("Not running."));
    }

    @Test
    void statusPrintsRunningWhenMonitorProcessIsAlive() throws Exception {
        Path logDir = tempDir.resolve("logs");
        Files.createDirectories(logDir);
        Path configFile = writeConfig(logDir);

        Process monitor = launchMonitorProcess(configFile);
        try {
            Path pidFile = logDir.resolve("monitor.pid");
            assertTrue(waitFor(() -> Files.exists(pidFile), 5_000));

            ExecutionResult status = execute("status", "--config", configFile.toString());

            assertEquals(0, status.exitCode());
            assertTrue(status.output().contains("JProxy: RUNNING (PID "));
        } finally {
            stopMonitor(configFile, monitor);
        }
    }

    @Test
    void startReturnsErrorWhenMonitorAlreadyRunning() throws Exception {
        Path logDir = tempDir.resolve("logs");
        Files.createDirectories(logDir);
        Path configFile = writeConfig(logDir);

        Process monitor = launchMonitorProcess(configFile);
        try {
            Path pidFile = logDir.resolve("monitor.pid");
            assertTrue(waitFor(() -> Files.exists(pidFile), 5_000));

            ExecutionResult start = execute("start", "--config", configFile.toString());

            assertEquals(1, start.exitCode());
            assertTrue(start.output().contains("Already running (PID "));
        } finally {
            stopMonitor(configFile, monitor);
        }
    }

    @Test
    void threatsUsesDefaultLimitOfTen() throws Exception {
        Path logDir = tempDir.resolve("logs");
        Files.createDirectories(logDir);
        Files.writeString(logDir.resolve("threats.jsonl"), threatLines(12), StandardCharsets.UTF_8);
        Path configFile = writeConfig(logDir);

        ExecutionResult threats = execute("threats", "--config", configFile.toString());

        assertEquals(0, threats.exitCode());
        String output = threats.output();
        assertEquals(10, countOccurrences(output, "\"pattern\""));
        assertFalse(output.contains("\"p0\""));
        assertFalse(output.contains("\"p1\""));
        assertTrue(output.contains("\"p11\""));
    }

    @Test
    void startCommandParsesMitmFlags() {
        JProxyMain.StartCommand command = new JProxyMain.StartCommand();
        new CommandLine(command).parseArgs("--no-mitm", "--insecure-upstream-tls");

        assertTrue(command.noMitm);
        assertTrue(command.insecureUpstreamTls);
    }

    @Test
    void configureLoggingSetsDirectoryAndLogProperties() throws Exception {
        String previousLevel = System.getProperty("log.level");
        String previousDir = System.getProperty("log.dir");
        String previousMaxBytes = System.getProperty("app.log.max_bytes");
        String previousBackups = System.getProperty("app.log.backups");
        try {
            Path logDir = tempDir.resolve("configured-logs");
            ConfigData configData = ConfigData.defaults().toBuilder()
                    .logDir(logDir)
                    .logLevel("warn")
                    .appLogMaxBytes(12345L)
                    .appLogBackups(7)
                    .build();

            invokeConfigureLogging(configData);

            assertTrue(Files.exists(logDir));
            assertEquals("WARN", System.getProperty("log.level"));
            assertEquals(logDir.toAbsolutePath().toString(), System.getProperty("log.dir"));
            assertEquals("12345", System.getProperty("app.log.max_bytes"));
            assertEquals("7", System.getProperty("app.log.backups"));
        } finally {
            restoreProperty("log.level", previousLevel);
            restoreProperty("log.dir", previousDir);
            restoreProperty("app.log.max_bytes", previousMaxBytes);
            restoreProperty("app.log.backups", previousBackups);
        }
    }

    @Test
    void configureLoggingLeavesLogLevelUnchangedWhenUnset() throws Exception {
        String previousLevel = System.getProperty("log.level");
        try {
            System.setProperty("log.level", "KEEP");
            ConfigData configData = ConfigData.defaults().toBuilder()
                    .logLevel(null)
                    .logDir(tempDir.resolve("configured-logs-no-level"))
                    .build();

            invokeConfigureLogging(configData);

            assertEquals("KEEP", System.getProperty("log.level"));
            assertNotEquals("", System.getProperty("log.dir"));
        } finally {
            restoreProperty("log.level", previousLevel);
        }
    }

    @Test
    void removeShutdownHookQuietlyRemovesRegisteredHook() {
        Thread hook = new Thread(() -> {
        }, "coverage-shutdown-hook");
        Runtime.getRuntime().addShutdownHook(hook);

        assertTrue(JProxyMain.removeShutdownHookQuietly(hook));
        assertFalse(JProxyMain.removeShutdownHookQuietly(hook));
    }

    private static void invokeConfigureLogging(ConfigData configData) throws Exception {
        Method method = JProxyMain.class.getDeclaredMethod("configureLogging", ConfigData.class);
        method.setAccessible(true);
        method.invoke(null, configData);
    }

    private static void restoreProperty(String key, String value) {
        if (value == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, value);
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

    private ExecutionResult stopMonitor(Path configFile, Process monitor) throws Exception {
        try {
            ExecutionResult stop = execute("stop", "--config", configFile.toString());
            waitFor(() -> !monitor.isAlive(), 5_000);
            return stop;
        } finally {
            if (monitor.isAlive()) {
                monitor.destroyForcibly();
                monitor.waitFor(5, TimeUnit.SECONDS);
            }
        }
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

    private static String threatLines(int count) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < count; i++) {
            sb.append("{\"pattern\":\"p")
                    .append(i)
                    .append("\",\"timestamp\":\"2026-01-01T00:00:")
                    .append(String.format("%02d", i))
                    .append("Z\"}")
                    .append(System.lineSeparator());
        }
        return sb.toString();
    }

    private static int countOccurrences(String text, String token) {
        int count = 0;
        int index = 0;
        while ((index = text.indexOf(token, index)) >= 0) {
            count++;
            index += token.length();
        }
        return count;
    }

    private record ExecutionResult(int exitCode, String output) {
    }

    @FunctionalInterface
    private interface Check {
        boolean get() throws Exception;
    }
}
