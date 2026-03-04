package com.jproxy.server.services;

import com.jproxy.server.config.ConfigData;
import com.jproxy.server.threat.ThreatData;
import com.jproxy.server.threat.ThreatRules;
import com.jproxy.server.threat.ThreatLogger;
import com.jproxy.server.util.Utf8ChunkDecoder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.ThreadFactory;
import java.util.function.Supplier;

public final class GatewayProxy implements AutoCloseable {
    private static final Logger LOGGER = LoggerFactory.getLogger(GatewayProxy.class);
    private static final int MIN_CONNECTION_WORKER_THREADS = 4;
    private static final int CONNECTION_WORKERS_PER_CORE = 2;
    private static final int MIN_PIPE_WORKER_THREADS = 8;
    private static final int PIPE_WORKERS_PER_CORE = 4;

    private final String bindHost;
    private final int localPort;
    private final String targetHost;
    private final int targetPort;
    private final ThreatLogger threatLogger;
    private final int maxScanBytes;
    private final int scanOverlapBytes;
    private final int maxConcurrentConnections;
    private final int connectTimeoutMillis;
    private final int ioTimeoutMillis;
    private final Supplier<Socket> upstreamSocketSupplier;
    private final Semaphore connectionPermits;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final ExecutorService connectionExecutor;
    private final ExecutorService pipeExecutor;
    private final int connectionWorkerThreads;
    private final int pipeWorkerThreads;

    private ServerSocket serverSocket;
    private volatile Thread acceptThread;
    private int boundPort;

    public static Builder builder(int localPort, int targetPort, ThreatLogger threatLogger, int maxScanBytes) {
        return new Builder(localPort, targetPort, threatLogger, maxScanBytes);
    }

    private GatewayProxy(Builder builder) {
        this.bindHost = Objects.requireNonNull(builder.bindHost, "bindHost");
        this.localPort = builder.localPort;
        this.targetHost = Objects.requireNonNull(builder.targetHost, "targetHost");
        this.targetPort = builder.targetPort;
        this.threatLogger = Objects.requireNonNull(builder.threatLogger, "threatLogger");
        this.maxScanBytes = builder.maxScanBytes;
        this.scanOverlapBytes = Math.max(0, Math.min(builder.scanOverlapBytes, maxScanBytes));
        this.maxConcurrentConnections = Math.max(1, builder.maxConcurrentConnections);
        this.connectTimeoutMillis = sanitizeConnectTimeoutMillis(builder.connectTimeout);
        this.ioTimeoutMillis = sanitizeIoTimeoutMillis(builder.ioTimeout);
        this.upstreamSocketSupplier = Objects.requireNonNull(builder.upstreamSocketSupplier, "upstreamSocketSupplier");
        this.connectionPermits = new Semaphore(this.maxConcurrentConnections, true);
        this.connectionWorkerThreads = connectionWorkerThreadCount(this.maxConcurrentConnections);
        this.pipeWorkerThreads = pipeWorkerThreadCount(this.maxConcurrentConnections, this.connectionWorkerThreads);
        ensureThreadPoolInvariant(this.connectionWorkerThreads, this.pipeWorkerThreads);
        this.connectionExecutor = Executors.newFixedThreadPool(
                this.connectionWorkerThreads,
                namedThreadFactory("gateway-handler")
        );
        this.pipeExecutor = Executors.newFixedThreadPool(
                this.pipeWorkerThreads,
                namedThreadFactory("gateway-pipe")
        );
    }

    public static final class Builder {
        private String bindHost = "127.0.0.1";
        private int localPort;
        private String targetHost = "127.0.0.1";
        private int targetPort;
        private ThreatLogger threatLogger;
        private int maxScanBytes;
        private int maxConcurrentConnections = ConfigData.DEFAULT_MAX_CONCURRENT_CONNECTIONS;
        private int scanOverlapBytes = ConfigData.DEFAULT_SCAN_OVERLAP_BYTES;
        private Duration connectTimeout = ConfigData.DEFAULT_CONNECT_TIMEOUT;
        private Duration ioTimeout = ConfigData.DEFAULT_IDLE_TIMEOUT;
        private Supplier<Socket> upstreamSocketSupplier = Socket::new;

        private Builder(int localPort, int targetPort, ThreatLogger threatLogger, int maxScanBytes) {
            this.localPort = localPort;
            this.targetPort = targetPort;
            this.threatLogger = threatLogger;
            this.maxScanBytes = maxScanBytes;
        }

        public Builder bindHost(String bindHost) {
            this.bindHost = bindHost;
            return this;
        }

        public Builder localPort(int localPort) {
            this.localPort = localPort;
            return this;
        }

        public Builder targetHost(String targetHost) {
            this.targetHost = targetHost;
            return this;
        }

        public Builder targetPort(int targetPort) {
            this.targetPort = targetPort;
            return this;
        }

        public Builder threatLogger(ThreatLogger threatLogger) {
            this.threatLogger = threatLogger;
            return this;
        }

        public Builder maxScanBytes(int maxScanBytes) {
            this.maxScanBytes = maxScanBytes;
            return this;
        }

        public Builder maxConcurrentConnections(int maxConcurrentConnections) {
            this.maxConcurrentConnections = maxConcurrentConnections;
            return this;
        }

        public Builder scanOverlapBytes(int scanOverlapBytes) {
            this.scanOverlapBytes = scanOverlapBytes;
            return this;
        }

        public Builder connectTimeout(Duration connectTimeout) {
            this.connectTimeout = connectTimeout;
            return this;
        }

        public Builder ioTimeout(Duration ioTimeout) {
            this.ioTimeout = ioTimeout;
            return this;
        }

        public Builder upstreamSocketSupplier(Supplier<Socket> upstreamSocketSupplier) {
            this.upstreamSocketSupplier = upstreamSocketSupplier;
            return this;
        }

        public GatewayProxy build() {
            return new GatewayProxy(this);
        }
    }

    public void start() throws IOException {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        try {
            serverSocket = new ServerSocket();
            serverSocket.bind(new InetSocketAddress(bindHost, localPort));
            boundPort = serverSocket.getLocalPort();
            acceptThread = new Thread(this::acceptLoop, "gateway-accept-" + boundPort);
            acceptThread.setDaemon(true);
            acceptThread.start();
            LOGGER.info(
                    "Gateway proxy listening on {}:{} -> {}:{} (maxConnections={}, handlerThreads={}, pipeThreads={})",
                    bindHost,
                    boundPort,
                    targetHost,
                    targetPort,
                    maxConcurrentConnections,
                    connectionWorkerThreads,
                    pipeWorkerThreads
            );
        } catch (IOException e) {
            running.set(false);
            if (serverSocket != null) {
                try {
                    serverSocket.close();
                } catch (IOException ignored) {
                }
            }
            serverSocket = null;
            acceptThread = null;
            boundPort = 0;
            throw e;
        }
    }

    public int getPort() {
        return boundPort;
    }

    public boolean isRunning() {
        Thread thread = acceptThread;
        ServerSocket socket = serverSocket;
        return running.get()
                && socket != null
                && !socket.isClosed()
                && thread != null
                && thread.isAlive();
    }

    private void acceptLoop() {
        while (running.get()) {
            try {
                Socket client = serverSocket.accept();
                if (!connectionPermits.tryAcquire()) {
                    // Reject early when the gateway is saturated so accepted sockets do
                    // not pile up waiting for workers.
                    closeSocketQuietly(client);
                    LOGGER.warn("Gateway connection rejected: concurrent connection limit ({}) reached", maxConcurrentConnections);
                    continue;
                }
                try {
                    connectionExecutor.submit(() -> {
                        try {
                            handleClient(client);
                        } finally {
                            connectionPermits.release();
                        }
                    });
                } catch (RejectedExecutionException e) {
                    connectionPermits.release();
                    closeSocketQuietly(client);
                    if (running.get()) {
                        LOGGER.debug("Gateway worker rejected connection task", e);
                    }
                }
            } catch (IOException e) {
                if (running.get()) {
                    LOGGER.debug("Gateway accept failed", e);
                }
            }
        }
    }

    private void handleClient(Socket client) {
        Socket upstreamSocket = Objects.requireNonNull(
                upstreamSocketSupplier.get(),
                "upstreamSocketSupplier returned null"
        );
        try (client; Socket upstream = upstreamSocket) {
            upstream.connect(new InetSocketAddress(targetHost, targetPort), connectTimeoutMillis);
            client.setSoTimeout(ioTimeoutMillis);
            upstream.setSoTimeout(ioTimeoutMillis);
            InputStream clientIn = client.getInputStream();
            OutputStream clientOut = client.getOutputStream();
            InputStream upstreamIn = upstream.getInputStream();
            OutputStream upstreamOut = upstream.getOutputStream();

            var forward = pipeExecutor.submit(() -> pipe(
                    clientIn,
                    upstreamOut,
                    "outbound",
                    String.valueOf(client.getRemoteSocketAddress()),
                    targetHost + ":" + targetPort
            ));

            var backward = pipeExecutor.submit(() -> pipe(
                    upstreamIn,
                    clientOut,
                    "inbound",
                    targetHost + ":" + targetPort,
                    String.valueOf(client.getRemoteSocketAddress())
            ));

            forward.get();
            backward.get();
        } catch (Exception e) {
            LOGGER.debug("Gateway connection handling failed", e);
        }
    }

    private void pipe(
            InputStream input,
            OutputStream output,
            String direction,
            String source,
            String dest
    ) {
        byte[] buffer = new byte[4096];
        int scannedBytes = 0;
        String tail = "";
        Utf8ChunkDecoder utf8Decoder = new Utf8ChunkDecoder();
        try {
            int read;
            while ((read = input.read(buffer)) >= 0) {
                if (scannedBytes < maxScanBytes) {
                    int scanLength = Math.min(read, maxScanBytes - scannedBytes);
                    String text = utf8Decoder.decode(buffer, 0, scanLength);
                    tail = scanGatewayText(text, tail, direction, source, dest);
                    scannedBytes += scanLength;

                    if (scannedBytes >= maxScanBytes) {
                        tail = scanGatewayText(utf8Decoder.finish(), tail, direction, source, dest);
                    }
                }
                // Always forward the full payload; scanning is observational only.
                output.write(buffer, 0, read);
                output.flush();
            }

            if (scannedBytes < maxScanBytes) {
                tail = scanGatewayText(utf8Decoder.finish(), tail, direction, source, dest);
            }
        } catch (IOException ignored) {
            // Tunnel shutdowns are expected when either side closes.
        } finally {
            try {
                output.close();
            } catch (IOException ignored) {
            }
        }
    }

    private String scanGatewayText(String text, String tail, String direction, String source, String dest) {
        if (text == null || text.isEmpty()) {
            return tail;
        }

        // Prefix each chunk with prior overlap so signatures split across chunk
        // boundaries still match after UTF-8-safe decoding.
        String scanInput = tail + text;
        List<ThreatData> threatData = ThreatRules.scan(scanInput, direction, source, dest, scanInput.length(), "gateway");
        for (ThreatData currThreat : threatData) {
            try {
                threatLogger.emit(currThreat);
            } catch (IOException e) {
                LOGGER.debug("Failed to emit gateway threat", e);
            }
        }
        return tailOf(scanInput, scanOverlapBytes);
    }

    private static String tailOf(String text, int maxChars) {
        if (maxChars <= 0 || text.isEmpty()) {
            return "";
        }
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(text.length() - maxChars);
    }

    private static int sanitizeConnectTimeoutMillis(Duration connectTimeout) {
        long raw = connectTimeout == null ? ConfigData.DEFAULT_CONNECT_TIMEOUT.toMillis() : connectTimeout.toMillis();
        if (raw < 1L) {
            return 1;
        }
        return (int) Math.min(raw, Integer.MAX_VALUE);
    }

    private static int sanitizeIoTimeoutMillis(Duration ioTimeout) {
        long raw = ioTimeout == null ? ConfigData.DEFAULT_IDLE_TIMEOUT.toMillis() : ioTimeout.toMillis();
        if (raw < 1L) {
            return 1;
        }
        return (int) Math.min(raw, Integer.MAX_VALUE);
    }

    static int connectionWorkerThreadCount(int maxConcurrentConnections) {
        int cappedConnections = Math.max(1, maxConcurrentConnections);
        int cpuBudget = Math.max(
                MIN_CONNECTION_WORKER_THREADS,
                Runtime.getRuntime().availableProcessors() * CONNECTION_WORKERS_PER_CORE
        );
        return Math.min(cappedConnections, cpuBudget);
    }

    static int pipeWorkerThreadCount(int maxConcurrentConnections, int connectionWorkerThreads) {
        int cappedConnections = Math.max(1, maxConcurrentConnections);
        int safeConnectionWorkers = Math.max(1, connectionWorkerThreads);
        long maxByConnections = Math.max(1L, (long) cappedConnections * 2L);
        int connectionBound = (int) Math.min(Integer.MAX_VALUE, maxByConnections);
        int cpuBudget = Math.max(
                MIN_PIPE_WORKER_THREADS,
                Runtime.getRuntime().availableProcessors() * PIPE_WORKERS_PER_CORE
        );
        int desired = Math.max(safeConnectionWorkers * 2, cpuBudget);
        return Math.min(connectionBound, desired);
    }

    static void ensureThreadPoolInvariant(int connectionWorkerThreads, int pipeWorkerThreads) {
        int safeConnectionWorkers = Math.max(1, connectionWorkerThreads);
        int minimumPipeWorkers = safeConnectionWorkers * 2;
        if (pipeWorkerThreads < minimumPipeWorkers) {
            throw new IllegalStateException(
                    "Invalid gateway worker sizing: pipeWorkerThreads=" + pipeWorkerThreads
                            + " must be >= " + minimumPipeWorkers
                            + " for connectionWorkerThreads=" + safeConnectionWorkers
            );
        }
    }

    @Override
    public void close() {
        running.set(false);
        if (serverSocket != null) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
        }
        Thread thread = acceptThread;
        if (thread != null) {
            thread.interrupt();
            try {
                thread.join(1_000);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }
        acceptThread = null;
        serverSocket = null;
        boundPort = 0;
        connectionExecutor.shutdownNow();
        pipeExecutor.shutdownNow();
    }

    private static void closeSocketQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    private static ThreadFactory namedThreadFactory(String prefix) {
        AtomicInteger threadCounter = new AtomicInteger(0);
        return task -> {
            Thread thread = new Thread(task, prefix + "-" + threadCounter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
    }
}
