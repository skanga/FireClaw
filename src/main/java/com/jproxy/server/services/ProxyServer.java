package com.jproxy.server.services;

import com.jproxy.server.config.ConfigData;
import com.jproxy.server.threat.ThreatLogger;
import com.jproxy.server.mitm.CaMaterialStore;
import com.jproxy.server.mitm.CaPasswordResolver;
import com.jproxy.server.mitm.Authority;
import com.jproxy.server.mitm.CertificateSniffingMitmManager;
import org.littleshoot.proxy.HttpProxyServer;
import org.littleshoot.proxy.impl.DefaultHttpProxyServer;
import org.littleshoot.proxy.impl.ThreadPoolConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

public final class ProxyServer implements AutoCloseable {
    private static final Logger LOGGER = LoggerFactory.getLogger(ProxyServer.class);

    private final ConfigData configData;
    private final ThreatLogger providedThreatLogger;
    private HttpProxyServer server;
    private int boundPort;
    private Path caCertificatePath;
    private ThreatLogger threatLogger;
    private final CountDownLatch stopLatch = new CountDownLatch(1);
    private final AtomicBoolean running = new AtomicBoolean(false);

    public ProxyServer(ConfigData configData) {
        this(configData, null);
    }

    public ProxyServer(ConfigData configData, ThreatLogger providedThreatLogger) {
        this.configData = configData;
        this.providedThreatLogger = providedThreatLogger;
    }

    public void start() throws Exception {
        if (running.get()) {
            return;
        }
        try {
            Files.createDirectories(configData.certDir());
            Files.createDirectories(configData.logDir());
            // Reuse a shared emitter when running under MonitorRuntime so HTTP and gateway
            // detections land in the same dedup/rotation pipeline.
            threatLogger = providedThreatLogger != null
                    ? providedThreatLogger
                    : new ThreatLogger(
                    configData.logDir(),
                    configData.dedupWindow(),
                    configData.appLogMaxBytes(),
                    configData.appLogBackups(),
                    configData.threatLogMaxBytes(),
                    configData.threatLogBackups()
            );

            int workerThreads = Math.max(8, Runtime.getRuntime().availableProcessors() * 2);
            ThreadPoolConfiguration threadPoolConfiguration = new ThreadPoolConfiguration()
                    .withAcceptorThreads(1)
                    .withClientToProxyWorkerThreads(workerThreads)
                    .withProxyToServerWorkerThreads(workerThreads);

            var bootstrap = DefaultHttpProxyServer.bootstrap()
                    .withPort(configData.port())
                    .withThreadPoolConfiguration(threadPoolConfiguration)
                    .withAllowLocalOnly(!configData.allowRemoteClients())
                    .withFiltersSource(new ThreatFiltersSource(
                            threatLogger,
                            configData.maxScanBytes(),
                            configData.scanOverlapBytes(),
                            configData.maxConcurrentConnections(),
                            configData.requestRewriteRules()
                    ))
                    .withIdleConnectionTimeout((int) configData.idleTimeout().toSeconds())
                    .withConnectTimeout((int) configData.connectTimeout().toMillis());

            if (configData.mitmEnabled()) {
                String caPassword = CaPasswordResolver.resolve(configData);
                Authority authority = new Authority(
                        configData.certDir().toFile(),
                        configData.caAlias(),
                        caPassword.toCharArray(),
                        configData.caCommonName(),
                        configData.caOrganization(),
                        configData.caOrganizationalUnitName(),
                        configData.certOrganization(),
                        configData.certOrganizationalUnitName()
                );
                // One-time CA rotation invalidates old trust material after migration and
                // forces clients to trust the new root explicitly.
                boolean rotated = CaMaterialStore.rotateOnFirstRun(configData.certDir(), configData.caAlias());
                if (rotated) {
                    LOGGER.warn("MITM CA was rotated for migration; clients must trust the new CA at {}",
                            authority.aliasFile(".pem").toPath().toAbsolutePath());
                }
                CertificateSniffingMitmManager mitmManager =
                        new CertificateSniffingMitmManager(authority, configData.insecureUpstreamTls());
                bootstrap.withManInTheMiddle(mitmManager);
                caCertificatePath = authority.aliasFile(".pem").toPath();
            } else {
                caCertificatePath = null;
            }

            server = bootstrap.start();
            running.set(true);

            boundPort = ((InetSocketAddress) server.getListenAddress()).getPort();
            LOGGER.info("Proxy listening on port {}", boundPort);
            if (caCertificatePath != null) {
                LOGGER.info("Proxy CA certificate path: {}", caCertificatePath.toAbsolutePath());
            } else {
                LOGGER.info("Proxy MITM disabled; running CONNECT tunnel mode");
            }
            LOGGER.info("Threat log path: {}", threatLogger.threatsFile().toAbsolutePath());
        } catch (Exception e) {
            if (providedThreatLogger == null && threatLogger != null) {
                try {
                    threatLogger.close();
                } catch (IOException closeError) {
                    e.addSuppressed(closeError);
                } finally {
                    threatLogger = null;
                }
            }
            throw e;
        }
    }

    public int getPort() {
        return boundPort;
    }

    public Path getCaCertificatePath() {
        return caCertificatePath;
    }

    public Path getThreatsFilePath() {
        return threatLogger != null ? threatLogger.threatsFile() : configData.logDir().resolve("threats.jsonl");
    }

    public ThreatLogger getThreatEmitter() {
        return threatLogger;
    }

    public boolean isRunning() {
        return running.get() && server != null && boundPort >= 0;
    }

    public void join() throws InterruptedException {
        if (server != null) {
            stopLatch.await();
        }
    }

    @Override
    public void close() {
        running.set(false);
        HttpProxyServer toStop = server;
        ThreatLogger ownedThreatLogger = providedThreatLogger == null ? threatLogger : null;
        server = null;
        boundPort = 0;
        threatLogger = providedThreatLogger;
        try {
            if (toStop != null) {
                toStop.stop();
            }
        } catch (Exception e) {
            LOGGER.warn("Error stopping server", e);
        } finally {
            if (ownedThreatLogger != null) {
                try {
                    ownedThreatLogger.close();
                } catch (IOException e) {
                    LOGGER.warn("Error closing threat logger", e);
                }
            }
            stopLatch.countDown();
        }
    }

}
