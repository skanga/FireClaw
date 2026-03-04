package com.jproxy.server.app;

import com.jproxy.server.util.HashUtils;
import com.jproxy.server.util.StringUtils;
import com.jproxy.server.util.ThreadUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.Duration;
import java.util.Locale;
import java.util.Optional;

public final class PidFileManager {
    private static final String KEY_PID = "pid";
    private static final String KEY_STARTED_AT = "started_at";
    private static final String KEY_FINGERPRINT = "fingerprint";
    private static final String KEY_COMMAND_HINT = "command_hint";

    private final Path pidFile;

    public PidFileManager(Path pidFile) {
        this.pidFile = pidFile;
    }

    public Optional<Long> readPid() {
        return readRecord().map(PidRecord::pid);
    }

    public boolean isRunning() {
        Optional<PidRecord> record = readRecord();
        if (record.isEmpty()) {
            return false;
        }
        Optional<ProcessHandle> processOpt = ProcessHandle.of(record.get().pid());
        if (processOpt.isEmpty() || !processOpt.get().isAlive()) {
            return false;
        }
        return isVerifiedJproxyProcess(processOpt.get(), record.get());
    }

    public void writeCurrentPid() throws IOException {
        ProcessHandle current = ProcessHandle.current();
        PidRecord record = PidRecord.fromCurrentProcess(current);

        Files.createDirectories(pidFile.getParent());
        Files.writeString(
                pidFile,
                record.serialize(),
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING
        );
    }

    public void clear() {
        try {
            Files.deleteIfExists(pidFile);
        } catch (IOException ignored) {
        }
    }

    public boolean stopExistingProcess(Duration timeout) {
        Optional<PidRecord> recordOpt = readRecord();
        if (recordOpt.isEmpty()) {
            return false;
        }
        PidRecord record = recordOpt.get();
        Optional<ProcessHandle> processOpt = ProcessHandle.of(record.pid());
        if (processOpt.isEmpty()) {
            clear();
            return false;
        }
        ProcessHandle process = processOpt.get();
        if (!process.isAlive()) {
            clear();
            return false;
        }
        if (!isVerifiedJproxyProcess(process, record)) {
            clear();
            return false;
        }

        process.destroy();
        Instant deadline = Instant.now().plus(timeout);
        while (Instant.now().isBefore(deadline)) {
            if (!process.isAlive()) {
                clear();
                return true;
            }
            ThreadUtils.sleepQuietly(100);
        }

        process.destroyForcibly();
        Instant forceDeadline = Instant.now().plusSeconds(3);
        while (Instant.now().isBefore(forceDeadline)) {
            if (!process.isAlive()) {
                clear();
                return true;
            }
            ThreadUtils.sleepQuietly(100);
        }
        return !process.isAlive();
    }

    public Path pidFile() {
        return pidFile;
    }

    private Optional<PidRecord> readRecord() {
        try {
            if (!Files.exists(pidFile)) {
                return Optional.empty();
            }
            String text = Files.readString(pidFile, StandardCharsets.UTF_8).trim();
            if (text.isEmpty()) {
                return Optional.empty();
            }

            // Backward compatibility: previous versions stored only the PID number.
            if (text.matches("\\d+")) {
                return Optional.of(new PidRecord(Long.parseLong(text), Optional.empty(), Optional.empty(), Optional.empty()));
            }

            Long pid = null;
            Long startedAt = null;
            String fingerprint = null;
            String commandHint = null;
            for (String line : text.split("\\R")) {
                String[] parts = line.split("=", 2);
                if (parts.length != 2) {
                    continue;
                }
                String key = parts[0].trim();
                String value = parts[1].trim();
                if (KEY_PID.equals(key)) {
                    pid = Long.parseLong(value);
                } else if (KEY_STARTED_AT.equals(key) && !value.isEmpty()) {
                    startedAt = Long.parseLong(value);
                } else if (KEY_FINGERPRINT.equals(key) && !value.isEmpty()) {
                    fingerprint = value;
                } else if (KEY_COMMAND_HINT.equals(key) && !value.isEmpty()) {
                    commandHint = value;
                }
            }
            if (pid == null) {
                return Optional.empty();
            }
            return Optional.of(new PidRecord(
                    pid,
                    Optional.ofNullable(startedAt),
                    Optional.ofNullable(fingerprint),
                    Optional.ofNullable(commandHint)
            ));
        } catch (Exception ignored) {
            return Optional.empty();
        }
    }

    private static boolean isVerifiedJproxyProcess(ProcessHandle process, PidRecord record) {
        ProcessHandle.Info info = process.info();
        boolean looksLikeFromProcess = looksLikeJproxy(fingerprintSource(info));
        boolean looksLikeFromRecord = record.commandHint().map(PidFileManager::looksLikeJproxy).orElse(false);
        if (!looksLikeFromProcess && !looksLikeFromRecord) {
            return false;
        }

        if (record.startedAtEpochMillis().isPresent()) {
            Optional<Long> processStart = info.startInstant().map(Instant::toEpochMilli);
            if (!startTimeMatches(record.startedAtEpochMillis(), processStart)) {
                return false;
            }
        }

        if (record.fingerprint().isPresent()) {
            Optional<String> processFingerprint = fingerprint(info);
            if (processFingerprint.isEmpty() || !processFingerprint.get().equals(record.fingerprint().get())) {
                return false;
            }
        }
        return true;
    }

    static boolean startTimeMatches(Optional<Long> recordedStart, Optional<Long> processStart) {
        if (recordedStart.isEmpty()) {
            return true;
        }
        return processStart.isEmpty() || processStart.get().equals(recordedStart.get());
    }

    private static boolean looksLikeJproxy(String value) {
        String fingerprintSource = value.toLowerCase(Locale.ROOT);
        return fingerprintSource.contains("jproxy")
                || fingerprintSource.contains("com.jproxy.server.app.jproxymain");
    }

    private static Optional<String> fingerprint(ProcessHandle.Info info) {
        String source = fingerprintSource(info);
        if (source.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(HashUtils.sha256Hex(source));
    }

    private static String fingerprintSource(ProcessHandle.Info info) {
        StringBuilder sb = new StringBuilder();
        info.command().ifPresent(v -> sb.append(v).append('\n'));
        info.commandLine().ifPresent(v -> sb.append(v).append('\n'));
        info.arguments().ifPresent(args -> {
            for (String arg : args) {
                sb.append(arg).append('\n');
            }
        });
        return sb.toString();
    }

    private static Optional<String> currentCommandHint() {
        String value = System.getProperty("sun.java.command");
        if (value == null || value.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(StringUtils.singleLine(value));
    }

    private record PidRecord(
            long pid,
            Optional<Long> startedAtEpochMillis,
            Optional<String> fingerprint,
            Optional<String> commandHint
    ) {
        static PidRecord fromCurrentProcess(ProcessHandle process) {
            ProcessHandle.Info info = process.info();
            Optional<Long> startedAt = info.startInstant().map(Instant::toEpochMilli);
            Optional<String> fingerprint = PidFileManager.fingerprint(info);
            Optional<String> commandHint = PidFileManager.currentCommandHint();
            return new PidRecord(process.pid(), startedAt, fingerprint, commandHint);
        }

        String serialize() {
            return KEY_PID + '=' + pid + System.lineSeparator() +
                    KEY_STARTED_AT + '=' + startedAtEpochMillis.map(String::valueOf).orElse("") +
                    System.lineSeparator() +
                    KEY_FINGERPRINT + '=' + fingerprint.orElse("") +
                    System.lineSeparator() +
                    KEY_COMMAND_HINT + '=' + commandHint.orElse("") +
                    System.lineSeparator();
        }
    }
}
