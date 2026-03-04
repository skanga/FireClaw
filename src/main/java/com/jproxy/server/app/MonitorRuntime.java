package com.jproxy.server.app;

import com.jproxy.server.config.ConfigData;
import com.jproxy.server.services.ProxyServer;
import com.jproxy.server.services.GatewayProxy;
import com.jproxy.server.services.SshWatcher;
import com.jproxy.server.threat.ThreatLogger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

public class MonitorRuntime implements AutoCloseable {
    private static final Logger LOGGER = LoggerFactory.getLogger(MonitorRuntime.class);
    private final ConfigData configData;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final CountDownLatch stopLatch = new CountDownLatch(1);

    private ProxyServer proxyServer;
    private GatewayProxy gatewayProxy;
    private SshWatcher sshWatcher;
    private ThreatLogger threatLogger;

    public MonitorRuntime(ConfigData configData) {
        this.configData = configData;
    }

    public void start() throws Exception {
        Files.createDirectories(configData.logDir());
        validatePortAssignments();
        // One emitter instance is shared so dedup/rotation is consistent across
        // HTTP proxy, gateway proxy, and SSH watcher events.
        ThreatLogger sharedThreatLogger = new ThreatLogger(
                configData.logDir(),
                configData.dedupWindow(),
                configData.appLogMaxBytes(),
                configData.appLogBackups(),
                configData.threatLogMaxBytes(),
                configData.threatLogBackups()
        );
        this.threatLogger = sharedThreatLogger;

        try {
            if (configData.enableHttpProxy()) {
                ProxyServer candidate = new ProxyServer(configData, sharedThreatLogger);
                candidate.start();
                proxyServer = candidate;
            }
            if (configData.enableGatewayProxy()) {
                GatewayProxy candidate = GatewayProxy.builder(
                                configData.gatewayLocalPort(),
                                configData.gatewayTargetPort(),
                                sharedThreatLogger,
                                configData.maxScanBytes()
                        )
                        .maxConcurrentConnections(configData.maxConcurrentConnections())
                        .scanOverlapBytes(configData.scanOverlapBytes())
                        .connectTimeout(configData.connectTimeout())
                        .ioTimeout(configData.idleTimeout())
                        .build();
                candidate.start();
                gatewayProxy = candidate;
            }
            if (configData.sshWatcherEnabled()) {
                SshWatcher candidate = new SshWatcher(sharedThreatLogger, configData.sshPollInterval());
                candidate.start();
                sshWatcher = candidate;
            }
        } catch (Exception e) {
            close();
            throw e;
        }
    }

    private void validatePortAssignments() throws IOException {
        if (configData.enableHttpProxy() && configData.enableGatewayProxy()) {
            int httpPort = configData.port();
            int gatewayPort = configData.gatewayLocalPort();
            if (httpPort != 0 && gatewayPort != 0 && httpPort == gatewayPort) {
                throw new IllegalArgumentException(
                        "http_proxy_port and gateway_local_port cannot both be " + httpPort
                );
            }
        }

        if (configData.enableHttpProxy()) {
            assertPortAvailable(
                    configData.allowRemoteClients() ? "0.0.0.0" : "127.0.0.1",
                    configData.port(),
                    "http_proxy_port"
            );
        }
        if (configData.enableGatewayProxy()) {
            assertPortAvailable("127.0.0.1", configData.gatewayLocalPort(), "gateway_local_port");
        }
    }

    private static void assertPortAvailable(String host, int port, String key) throws IOException {
        if (port == 0) {
            return;
        }
        try (ServerSocket socket = new ServerSocket()) {
            socket.bind(new InetSocketAddress(host, port));
        } catch (IOException e) {
            throw new IOException(
                    "Configured " + key + " (" + port + ") is unavailable on " + host
                            + ". Use a free port or stop the conflicting process.",
                    e
            );
        }
    }

    public void join() throws InterruptedException {
        stopLatch.await();
    }

    public boolean isHttpProxyRunning() {
        return proxyServer != null && proxyServer.isRunning();
    }

    public boolean isGatewayProxyRunning() {
        return gatewayProxy != null && gatewayProxy.isRunning();
    }

    public boolean isSshWatcherRunning() {
        return sshWatcher != null && sshWatcher.isRunning();
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        SshWatcher sshWatcherToClose = sshWatcher;
        GatewayProxy gatewayProxyToClose = gatewayProxy;
        ProxyServer proxyServerToClose = proxyServer;
        ThreatLogger threatLoggerToClose = threatLogger;
        sshWatcher = null;
        gatewayProxy = null;
        proxyServer = null;
        threatLogger = null;
        // Close in reverse startup order to reduce chance of late writes after
        // transport services shut down.
        if (sshWatcherToClose != null) {
            sshWatcherToClose.close();
        }
        if (gatewayProxyToClose != null) {
            gatewayProxyToClose.close();
        }
        if (proxyServerToClose != null) {
            proxyServerToClose.close();
        }
        if (threatLoggerToClose != null) {
            try {
                threatLoggerToClose.close();
            } catch (IOException e) {
                LOGGER.warn("Error closing threat logger", e);
            }
        }
        stopLatch.countDown();
    }
}
