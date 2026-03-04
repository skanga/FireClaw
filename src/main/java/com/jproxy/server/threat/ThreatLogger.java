package com.jproxy.server.threat;

import com.jproxy.server.config.ConfigData;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

public final class ThreatLogger implements AutoCloseable {
    private static final String JSONL_LINE_ENDING = "\n";
    static final int DEFAULT_MAX_DEDUP_ENTRIES = 100_000;
    static final int DEFAULT_DEDUP_PRUNE_EVERY_EMITS = 128;
    static final Duration DEFAULT_DEDUP_PRUNE_INTERVAL = Duration.ofSeconds(2);

    private final Path logDir;
    private final Path threatsFile;
    private final Path appLogFile;
    private final Duration dedupWindow;
    private final long maxAppLogBytes;
    private final int appLogBackups;
    private final long maxThreatLogBytes;
    private final int threatLogBackups;
    private final int maxDedupEntries;
    private final int dedupPruneEveryEmits;
    private final Duration dedupPruneInterval;
    private final Map<String, Instant> dedupSeen = new ConcurrentHashMap<>();
    private final ReentrantLock writeLock = new ReentrantLock();
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final AtomicBoolean pruneInProgress = new AtomicBoolean(false);
    private final AtomicLong emitsSincePrune = new AtomicLong(0);
    private volatile Instant lastDedupPruneAt;
    private BufferedWriter threatWriter;
    private BufferedWriter appWriter;

    public ThreatLogger(Path logDir, Duration dedupWindow) throws IOException {
        this(
                logDir,
                dedupWindow,
                ConfigData.DEFAULT_APP_LOG_MAX_BYTES,
                ConfigData.DEFAULT_APP_LOG_BACKUPS,
                ConfigData.DEFAULT_THREAT_LOG_MAX_BYTES,
                ConfigData.DEFAULT_THREAT_LOG_BACKUPS
        );
    }

    public ThreatLogger(Path logDir, Duration dedupWindow, long maxAppLogBytes, int appLogBackups) throws IOException {
        this(
                logDir,
                dedupWindow,
                maxAppLogBytes,
                appLogBackups,
                ConfigData.DEFAULT_THREAT_LOG_MAX_BYTES,
                ConfigData.DEFAULT_THREAT_LOG_BACKUPS
        );
    }

    public ThreatLogger(
            Path logDir,
            Duration dedupWindow,
            long maxAppLogBytes,
            int appLogBackups,
            long maxThreatLogBytes,
            int threatLogBackups
    ) throws IOException {
        this(
                logDir,
                dedupWindow,
                maxAppLogBytes,
                appLogBackups,
                maxThreatLogBytes,
                threatLogBackups,
                DEFAULT_MAX_DEDUP_ENTRIES,
                DEFAULT_DEDUP_PRUNE_EVERY_EMITS,
                DEFAULT_DEDUP_PRUNE_INTERVAL
        );
    }

    ThreatLogger(
            Path logDir,
            Duration dedupWindow,
            long maxAppLogBytes,
            int appLogBackups,
            long maxThreatLogBytes,
            int threatLogBackups,
            int maxDedupEntries
    ) throws IOException {
        this(
                logDir,
                dedupWindow,
                maxAppLogBytes,
                appLogBackups,
                maxThreatLogBytes,
                threatLogBackups,
                maxDedupEntries,
                DEFAULT_DEDUP_PRUNE_EVERY_EMITS,
                DEFAULT_DEDUP_PRUNE_INTERVAL
        );
    }

    ThreatLogger(
            Path logDir,
            Duration dedupWindow,
            long maxAppLogBytes,
            int appLogBackups,
            long maxThreatLogBytes,
            int threatLogBackups,
            int maxDedupEntries,
            int dedupPruneEveryEmits,
            Duration dedupPruneInterval
    ) throws IOException {
        this.logDir = logDir;
        this.dedupWindow = dedupWindow;
        this.maxAppLogBytes = Math.max(1L, maxAppLogBytes);
        this.appLogBackups = Math.max(1, appLogBackups);
        this.maxThreatLogBytes = Math.max(1L, maxThreatLogBytes);
        this.threatLogBackups = Math.max(1, threatLogBackups);
        this.maxDedupEntries = Math.max(1, maxDedupEntries);
        this.dedupPruneEveryEmits = Math.max(1, dedupPruneEveryEmits);
        this.dedupPruneInterval = dedupPruneInterval == null
                ? DEFAULT_DEDUP_PRUNE_INTERVAL
                : (dedupPruneInterval.isNegative() ? Duration.ZERO : dedupPruneInterval);
        this.threatsFile = logDir.resolve("threats.jsonl");
        this.appLogFile = logDir.resolve("jproxy.log");
        this.lastDedupPruneAt = Instant.now();

        Files.createDirectories(logDir);
        if (Files.notExists(threatsFile)) {
            Files.createFile(threatsFile);
        }
        if (Files.notExists(appLogFile)) {
            Files.createFile(appLogFile);
        }
        this.threatWriter = openWriter(threatsFile);
        this.appWriter = openWriter(appLogFile);
    }

    public boolean emit(ThreatData threatData) throws IOException {
        if (closed.get()) {
            throw new IOException("ThreatLogger is closed");
        }
        Instant now = Instant.now();
        maybePruneExpiredDedupEntries(now);

        String dedupKey = threatData.dedupKey();
        enforceDedupCapacity(dedupKey, now);
        AtomicBoolean shouldEmit = new AtomicBoolean(false);
        dedupSeen.compute(dedupKey, (key, lastSeen) -> {
            if (lastSeen != null && Duration.between(lastSeen, now).compareTo(dedupWindow) < 0) {
                return lastSeen;
            }
            shouldEmit.set(true);
            return now;
        });
        if (!shouldEmit.get()) {
            return false;
        }

        String jsonLine = threatData.toJsonLine() + JSONL_LINE_ENDING;
        String appLine = String.format(
                "%s [WARN] [%s/%s] %s | %s%s",
                now,
                threatData.protocol().toUpperCase(),
                threatData.direction(),
                threatData.threatType(),
                sanitizeSnippet(threatData.snippet()),
                System.lineSeparator()
        );

        writeLock.lock();
        try {
            if (closed.get()) {
                throw new IOException("ThreatLogger is closed");
            }
            // Rotate before append so each write lands in the active generation.
            rotateThreatLogIfNeeded();
            rotateAppLogIfNeeded();
            threatWriter.write(jsonLine);
            threatWriter.flush();
            appWriter.write(appLine);
            appWriter.flush();
        } finally {
            writeLock.unlock();
        }
        return true;
    }

    public Path threatsFile() {
        return threatsFile;
    }

    public Path appLogFile() {
        return appLogFile;
    }

    public Path logDir() {
        return logDir;
    }

    private void rotateAppLogIfNeeded() throws IOException {
        appWriter = rotateLogIfNeeded(appLogFile, maxAppLogBytes, appLogBackups, appWriter);
    }

    private void rotateThreatLogIfNeeded() throws IOException {
        threatWriter = rotateLogIfNeeded(threatsFile, maxThreatLogBytes, threatLogBackups, threatWriter);
    }

    private static BufferedWriter rotateLogIfNeeded(
            Path file,
            long maxBytes,
            int backups,
            BufferedWriter writer
    ) throws IOException {
        if (Files.notExists(file)) {
            closeWriter(writer);
            Files.createFile(file);
            return openWriter(file);
        }
        if (Files.size(file) < maxBytes) {
            if (writer == null) {
                return openWriter(file);
            }
            return writer;
        }

        closeWriter(writer);
        // Stage a snapshot first so a partial rotation never loses the current generation.
        Path staged = file.resolveSibling(file.getFileName() + ".rotate.tmp");
        Files.deleteIfExists(staged);
        Files.copy(file, staged, StandardCopyOption.REPLACE_EXISTING);

        // Shift N-1 -> N first so we never overwrite newer generations.
        Path oldest = file.resolveSibling(file.getFileName() + "." + backups);
        Files.deleteIfExists(oldest);
        for (int i = backups - 1; i >= 1; i--) {
            Path src = file.resolveSibling(file.getFileName() + "." + i);
            if (Files.exists(src)) {
                Path dst = file.resolveSibling(file.getFileName() + "." + (i + 1));
                Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING);
            }
        }
        Path firstBackup = file.resolveSibling(file.getFileName() + ".1");
        moveReplacingPreferAtomic(staged, firstBackup);
        Files.writeString(file, "", StandardCharsets.UTF_8, StandardOpenOption.TRUNCATE_EXISTING);
        return openWriter(file);
    }

    private static BufferedWriter openWriter(Path file) throws IOException {
        return Files.newBufferedWriter(
                file,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND
        );
    }

    private static void moveReplacingPreferAtomic(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException ex) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static String sanitizeSnippet(String snippet) {
        return snippet.replace('\n', ' ').replace('\r', ' ');
    }

    private void maybePruneExpiredDedupEntries(Instant now) {
        if (dedupSeen.isEmpty()) {
            return;
        }
        long emits = emitsSincePrune.incrementAndGet();
        boolean dueByCount = emits >= dedupPruneEveryEmits;
        boolean dueByTime = !now.isBefore(lastDedupPruneAt.plus(dedupPruneInterval));
        if (!dueByCount && !dueByTime) {
            return;
        }
        if (!pruneInProgress.compareAndSet(false, true)) {
            return;
        }
        try {
            pruneExpiredDedupEntries(now);
            emitsSincePrune.set(0);
            lastDedupPruneAt = now;
        } finally {
            pruneInProgress.set(false);
        }
    }

    private void pruneExpiredDedupEntries(Instant now) {
        if (dedupSeen.isEmpty()) {
            return;
        }
        if (dedupWindow.isZero() || dedupWindow.isNegative()) {
            dedupSeen.clear();
            return;
        }
        Instant cutoff = now.minus(dedupWindow);
        dedupSeen.entrySet().removeIf(entry -> !entry.getValue().isAfter(cutoff));
    }

    private void enforceDedupCapacity(String incomingDedupKey, Instant now) {
        if (dedupSeen.size() < maxDedupEntries) {
            return;
        }
        if (dedupSeen.containsKey(incomingDedupKey)) {
            return;
        }
        pruneExpiredDedupEntries(now);
        emitsSincePrune.set(0);
        lastDedupPruneAt = now;
        if (dedupSeen.size() < maxDedupEntries || dedupSeen.containsKey(incomingDedupKey)) {
            return;
        }
        dedupSeen.clear();
    }

    @Override
    public void close() throws IOException {
        if (closed.getAndSet(true)) {
            return;
        }
        writeLock.lock();
        try {
            IOException first = null;
            try {
                closeWriter(threatWriter);
            } catch (IOException e) {
                first = e;
            } finally {
                threatWriter = null;
            }
            try {
                closeWriter(appWriter);
            } catch (IOException e) {
                if (first == null) {
                    first = e;
                } else {
                    first.addSuppressed(e);
                }
            } finally {
                appWriter = null;
            }
            if (first != null) {
                throw first;
            }
        } finally {
            writeLock.unlock();
        }
    }

    private static void closeWriter(BufferedWriter writer) throws IOException {
        if (writer != null) {
            writer.close();
        }
    }
}
