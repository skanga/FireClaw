package com.jproxy.server.app;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PidFileManagerTest {
    @TempDir
    Path tempDir;

    @Test
    void stopClearsStalePidFile() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        Files.writeString(pidFile, "999999", StandardCharsets.UTF_8);

        PidFileManager manager = new PidFileManager(pidFile);
        boolean stopped = manager.stopExistingProcess(Duration.ofMillis(100));

        assertFalse(stopped);
        assertFalse(Files.exists(pidFile));
    }

    @Test
    void readPidReturnsEmptyWhenPidFileMissing() {
        Path pidFile = tempDir.resolve("monitor.pid");
        PidFileManager manager = new PidFileManager(pidFile);

        assertTrue(manager.readPid().isEmpty());
        assertFalse(manager.isRunning());
    }

    @Test
    void readPidReturnsEmptyWhenPidRecordHasNoPidField() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        Files.writeString(pidFile, "started_at=12345", StandardCharsets.UTF_8);

        PidFileManager manager = new PidFileManager(pidFile);

        assertTrue(manager.readPid().isEmpty());
    }

    @Test
    void readPidParsesLegacyNumericFormat() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        Files.writeString(pidFile, "4242", StandardCharsets.UTF_8);

        PidFileManager manager = new PidFileManager(pidFile);

        assertEquals(Optional.of(4242L), manager.readPid());
    }

    @Test
    void readPidReturnsEmptyForMalformedRecord() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        Files.writeString(pidFile, "pid=not-a-number", StandardCharsets.UTF_8);

        PidFileManager manager = new PidFileManager(pidFile);

        assertTrue(manager.readPid().isEmpty());
    }

    @Test
    void writeAndClearPidFile() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        PidFileManager manager = new PidFileManager(pidFile);

        manager.writeCurrentPid();
        assertTrue(Files.exists(pidFile));
        String fileText = Files.readString(pidFile, StandardCharsets.UTF_8);
        assertTrue(fileText.contains("pid="));
        assertTrue(fileText.contains("started_at="));
        assertTrue(fileText.contains("fingerprint="));
        assertTrue(fileText.contains("command_hint="));

        manager.clear();
        assertFalse(Files.exists(pidFile));
    }

    @Test
    void readPidReturnsCurrentPidFromStructuredRecord() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        PidFileManager manager = new PidFileManager(pidFile);

        manager.writeCurrentPid();

        assertEquals(Optional.of(ProcessHandle.current().pid()), manager.readPid());
    }

    @Test
    void stopRefusesToKillNonJproxyProcess() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        Process sleeper = launchSleeper();
        try {
            Files.writeString(pidFile, String.valueOf(sleeper.pid()), StandardCharsets.UTF_8);
            PidFileManager manager = new PidFileManager(pidFile);

            boolean stopped = manager.stopExistingProcess(Duration.ofMillis(300));

            assertFalse(stopped);
            assertTrue(sleeper.isAlive());
        } finally {
            sleeper.destroyForcibly();
            sleeper.waitFor();
        }
    }

    @Test
    void stopClearsPidFileWhenProcessHandleExistsButIsNotAlive() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        Process sleeper = launchSleeper();
        long pid = sleeper.pid();
        sleeper.destroyForcibly();
        sleeper.waitFor();
        Files.writeString(pidFile, String.valueOf(pid), StandardCharsets.UTF_8);

        PidFileManager manager = new PidFileManager(pidFile);
        boolean stopped = manager.stopExistingProcess(Duration.ofMillis(100));

        assertFalse(stopped);
        assertFalse(Files.exists(pidFile));
    }

    @Test
    void isRunningReturnsFalseWhenFingerprintDoesNotMatch() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        long currentPid = ProcessHandle.current().pid();
        Files.writeString(pidFile, """
                pid=%d
                started_at=
                fingerprint=definitely-not-the-current-fingerprint
                command_hint=jproxy
                """.formatted(currentPid), StandardCharsets.UTF_8);

        PidFileManager manager = new PidFileManager(pidFile);

        assertFalse(manager.isRunning());
    }

    @Test
    void stopClearsPidFileWhenProcessIsAliveButNotVerified() throws Exception {
        Path pidFile = tempDir.resolve("monitor.pid");
        long currentPid = ProcessHandle.current().pid();
        Files.writeString(pidFile, """
                pid=%d
                started_at=
                fingerprint=definitely-not-the-current-fingerprint
                command_hint=jproxy
                """.formatted(currentPid), StandardCharsets.UTF_8);

        PidFileManager manager = new PidFileManager(pidFile);
        boolean stopped = manager.stopExistingProcess(Duration.ofMillis(100));

        assertFalse(stopped);
        assertFalse(Files.exists(pidFile));
    }

    @Test
    void startTimeMatchesWhenRecordHasNoStartTime() {
        assertTrue(PidFileManager.startTimeMatches(Optional.empty(), Optional.empty()));
    }

    @Test
    void startTimeMatchesWhenProcessStartTimeUnavailable() {
        assertTrue(PidFileManager.startTimeMatches(Optional.of(123L), Optional.empty()));
    }

    @Test
    void startTimeMatchesWhenStartTimesEqual() {
        assertTrue(PidFileManager.startTimeMatches(Optional.of(123L), Optional.of(123L)));
    }

    @Test
    void startTimeDoesNotMatchWhenStartTimesDiffer() {
        assertFalse(PidFileManager.startTimeMatches(Optional.of(123L), Optional.of(124L)));
    }

    private static Process launchSleeper() throws Exception {
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = System.getProperty("java.class.path");
        List<String> command = new ArrayList<>();
        command.add(javaBin);
        command.add("-cp");
        command.add(classpath);
        command.add(SleeperMain.class.getName());
        return new ProcessBuilder(command).start();
    }

    public static final class SleeperMain {
        public static void main(String[] args) throws Exception {
            Thread.sleep(30_000);
        }
    }
}
