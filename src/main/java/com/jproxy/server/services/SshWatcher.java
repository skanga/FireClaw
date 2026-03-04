package com.jproxy.server.services;

import com.jproxy.server.threat.ThreatLogger;
import com.jproxy.server.threat.ThreatData;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

public final class SshWatcher implements AutoCloseable {
    private static final Logger LOGGER = LoggerFactory.getLogger(SshWatcher.class);
    private static final Duration COMMAND_TIMEOUT = Duration.ofSeconds(5);

    private final ThreatLogger threatLogger;
    private final Duration pollInterval;
    private final Supplier<Set<String>> connectionReader;
    private final CommandRunner commandRunner;
    private final ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile Set<String> seenConnections = new HashSet<>();

    @FunctionalInterface
    interface CommandRunner {
        CommandProbeResult run(String[] command, Duration timeout);
    }

    enum CommandProbeStatus {
        SUCCESS,
        UNAVAILABLE,
        FAILED
    }

    record CommandProbeResult(CommandProbeStatus status, String output) {
        static CommandProbeResult success(String output) {
            return new CommandProbeResult(CommandProbeStatus.SUCCESS, output == null ? "" : output);
        }

        static CommandProbeResult unavailable() {
            return new CommandProbeResult(CommandProbeStatus.UNAVAILABLE, "");
        }

        static CommandProbeResult failed() {
            return new CommandProbeResult(CommandProbeStatus.FAILED, "");
        }

        boolean isSuccess() {
            return status == CommandProbeStatus.SUCCESS;
        }
    }

    public SshWatcher(ThreatLogger threatLogger, Duration pollInterval) {
        this(threatLogger, pollInterval, null, null);
    }

    SshWatcher(ThreatLogger threatLogger, Duration pollInterval, Supplier<Set<String>> connectionReader) {
        this(threatLogger, pollInterval, connectionReader, null);
    }

    SshWatcher(
            ThreatLogger threatLogger,
            Duration pollInterval,
            Supplier<Set<String>> connectionReader,
            CommandRunner commandRunner
    ) {
        this.threatLogger = threatLogger;
        this.pollInterval = pollInterval;
        this.commandRunner = commandRunner != null ? commandRunner : SshWatcher::runCommand;
        this.connectionReader = connectionReader != null ? connectionReader : this::readEstablishedSshConnections;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        try {
            executor.scheduleWithFixedDelay(this::pollOnceSafe, 0, pollInterval.toSeconds(), TimeUnit.SECONDS);
        } catch (RejectedExecutionException e) {
            running.set(false);
            throw e;
        }
    }

    public boolean isRunning() {
        return running.get() && !executor.isShutdown() && !executor.isTerminated();
    }

    private void pollOnceSafe() {
        try {
            Set<String> current = connectionReader.get();
            for (String connection : current) {
                if (!seenConnections.contains(connection)) {
                    // Emit only on first observation of a connection string to avoid
                    // repeating alerts on every poll cycle.
                    threatLogger.emit(new ThreatData(
                            "outbound",
                            "ssh",
                            "SSH_CONNECT",
                            "established_connection",
                            connection,
                            "",
                            connection,
                            Instant.now()
                    ));
                }
            }
            seenConnections = current;
        } catch (Exception e) {
            LOGGER.debug("SSH watcher poll failed", e);
        }
    }

    void pollOnceForTest() {
        pollOnceSafe();
    }

    static Set<String> parseSshConnections(String output) {
        Set<String> result = new HashSet<>();
        if (output == null || output.isBlank()) {
            return result;
        }
        String[] lines = output.split("\\R");
        for (String line : lines) {
            String l = line.trim();
            if (l.isEmpty()) {
                continue;
            }
            String normalized = l.toUpperCase(Locale.ROOT);
            boolean established = normalized.contains("ESTAB");
            boolean hasRemoteSshPort = hasRemotePort(l, 22);
            if (established && hasRemoteSshPort) {
                result.add(l);
            }
        }
        return result;
    }

    private static boolean hasRemotePort(String line, int expectedPort) {
        Integer remotePort = extractRemotePort(line);
        return remotePort != null && remotePort == expectedPort;
    }

    private static Integer extractRemotePort(String line) {
        String[] tokens = line.trim().split("\\s+");
        int endpointCount = 0;
        for (String token : tokens) {
            Integer port = extractPort(token);
            if (port == null) {
                continue;
            }
            endpointCount++;
            if (endpointCount == 2) {
                return port;
            }
        }
        return null;
    }

    private static Integer extractPort(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        int colonIndex = token.lastIndexOf(':');
        if (colonIndex < 0 || colonIndex == token.length() - 1) {
            return null;
        }
        String portPart = token.substring(colonIndex + 1);
        if (!portPart.chars().allMatch(Character::isDigit)) {
            return null;
        }
        try {
            return Integer.parseInt(portPart);
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private Set<String> readEstablishedSshConnections() {
        return readEstablishedSshConnections(
                List.of(
                        new String[]{"ss", "-tnp"},
                        new String[]{"netstat", "-tn"},
                        new String[]{"netstat", "-ano"}
                ),
                COMMAND_TIMEOUT,
                commandRunner
        );
    }

    static Set<String> readEstablishedSshConnections(
            List<String[]> commands,
            Duration timeout,
            CommandRunner commandRunner
    ) {
        for (String[] command : commands) {
            CommandProbeResult result = commandRunner.run(command, timeout);
            if (result == null || !result.isSuccess()) {
                continue;
            }
            // Stop at the first command that executed successfully, even if no
            // SSH connections are currently present.
            return parseSshConnections(result.output());
        }
        return Set.of();
    }

    static CommandProbeResult runCommand(String[] command, Duration timeout) {
        Process process = null;
        Thread readerThread = null;
        StreamCollector output = new StreamCollector();
        try {
            process = new ProcessBuilder(command).redirectErrorStream(true).start();
            Process runningProcess = process;
            readerThread = new Thread(
                    () -> output.consume(runningProcess.getInputStream()),
                    "ssh-watcher-command-reader"
            );
            readerThread.setDaemon(true);
            readerThread.start();

            boolean finished = process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS);
            if (!finished) {
                process.destroyForcibly();
                process.waitFor(1, TimeUnit.SECONDS);
                awaitReaderThread(readerThread, Duration.ofSeconds(1));
                return CommandProbeResult.failed();
            }
            if (!awaitReaderThread(readerThread, Duration.ofSeconds(1))) {
                return CommandProbeResult.failed();
            }
            if (output.hasError()) {
                return CommandProbeResult.failed();
            }
            int exitCode = process.exitValue();
            if (exitCode != 0) {
                return CommandProbeResult.failed();
            }
            return CommandProbeResult.success(output.asUtf8String());
        } catch (IOException e) {
            return isCommandUnavailable(e) ? CommandProbeResult.unavailable() : CommandProbeResult.failed();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return CommandProbeResult.failed();
        } catch (Exception ignored) {
            return CommandProbeResult.failed();
        } finally {
            if (process != null && process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    private static boolean awaitReaderThread(Thread readerThread, Duration timeout) throws InterruptedException {
        if (readerThread == null) {
            return true;
        }
        long timeoutMillis = Math.max(1L, timeout.toMillis());
        readerThread.join(timeoutMillis);
        if (readerThread.isAlive()) {
            readerThread.interrupt();
            return false;
        }
        return true;
    }

    private static boolean isCommandUnavailable(IOException error) {
        String message = error.getMessage();
        if (message == null || message.isBlank()) {
            return false;
        }
        String normalized = message.toLowerCase(Locale.ROOT);
        return normalized.contains("error=2")
                || normalized.contains("no such file")
                || normalized.contains("cannot find the file")
                || normalized.contains("not found");
    }

    private static final class StreamCollector {
        private final java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        private final java.util.concurrent.atomic.AtomicReference<IOException> error = new java.util.concurrent.atomic.AtomicReference<>();

        void consume(InputStream in) {
            try (InputStream stream = in) {
                stream.transferTo(buffer);
            } catch (IOException e) {
                error.set(e);
            }
        }

        boolean hasError() {
            return error.get() != null;
        }

        String asUtf8String() {
            return buffer.toString(StandardCharsets.UTF_8);
        }
    }

    @Override
    public void close() {
        running.set(false);
        executor.shutdownNow();
    }
}
