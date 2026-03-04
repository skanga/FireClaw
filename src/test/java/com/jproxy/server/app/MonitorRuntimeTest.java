package com.jproxy.server.app;

import com.jproxy.server.config.ConfigData;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;

class MonitorRuntimeTest {
    @TempDir
    Path tempDir;

    @Test
    void startsOnlyEnabledComponents() throws Exception {
        ConfigData configData = configForFlags(true, true, true);
        MonitorRuntime runtime = new MonitorRuntime(configData);
        try {
            runtime.start();
            assertTrue(runtime.isHttpProxyRunning());
            assertTrue(runtime.isGatewayProxyRunning());
            assertTrue(runtime.isSshWatcherRunning());
        } finally {
            runtime.close();
        }
    }

    @Test
    void skipsDisabledComponents() throws Exception {
        ConfigData configData = configForFlags(false, false, false);
        MonitorRuntime runtime = new MonitorRuntime(configData);
        try {
            runtime.start();
            assertFalse(runtime.isHttpProxyRunning());
            assertFalse(runtime.isGatewayProxyRunning());
            assertFalse(runtime.isSshWatcherRunning());
        } finally {
            runtime.close();
        }
    }

    @Test
    void failsFastWhenHttpPortIsAlreadyInUse() throws Exception {
        int occupiedPort;
        try (ServerSocket occupied = new ServerSocket(0)) {
            occupiedPort = occupied.getLocalPort();

            ConfigData configData = ConfigData.defaults().toBuilder()
                    .port(occupiedPort)
                    .gatewayLocalPort(0)
                    .enableHttpProxy(true)
                    .enableGatewayProxy(false)
                    .sshWatcherEnabled(false)
                    .logDir(tempDir)
                    .build();

            MonitorRuntime runtime = new MonitorRuntime(configData);
            try {
                IOException thrown = assertThrows(IOException.class, runtime::start);
                assertTrue(thrown.getMessage().contains("http_proxy_port"));
                assertTrue(thrown.getMessage().contains(String.valueOf(occupiedPort)));
            } finally {
                runtime.close();
            }
        }
    }

    @Test
    void failsFastWhenHttpAndGatewayPortsConflict() {
        ConfigData configData = ConfigData.defaults().toBuilder()
                .port(19090)
                .gatewayLocalPort(19090)
                .enableHttpProxy(true)
                .enableGatewayProxy(true)
                .sshWatcherEnabled(false)
                .logDir(tempDir)
                .build();

        MonitorRuntime runtime = new MonitorRuntime(configData);
        try {
            IllegalArgumentException thrown = assertThrows(IllegalArgumentException.class, runtime::start);
            assertTrue(thrown.getMessage().contains("http_proxy_port"));
            assertTrue(thrown.getMessage().contains("gateway_local_port"));
        } finally {
            runtime.close();
        }
    }

    @Test
    void runningChecksReflectClosedState() throws Exception {
        ConfigData configData = configForFlags(true, true, true);
        MonitorRuntime runtime = new MonitorRuntime(configData);
        runtime.start();

        assertTrue(runtime.isHttpProxyRunning());
        assertTrue(runtime.isGatewayProxyRunning());
        assertTrue(runtime.isSshWatcherRunning());

        runtime.close();

        assertFalse(runtime.isHttpProxyRunning());
        assertFalse(runtime.isGatewayProxyRunning());
        assertFalse(runtime.isSshWatcherRunning());
    }

    @Test
    void failedHttpStartupDoesNotMarkProxyAsRunning() throws Exception {
        Path certFile = tempDir.resolve("not-a-directory");
        Files.writeString(certFile, "x");

        ConfigData configData = ConfigData.defaults().toBuilder()
                .port(0)
                .enableHttpProxy(true)
                .enableGatewayProxy(false)
                .sshWatcherEnabled(false)
                .certDir(certFile)
                .logDir(tempDir)
                .build();

        MonitorRuntime runtime = new MonitorRuntime(configData);
        try {
            assertThrows(IOException.class, runtime::start);
            assertFalse(runtime.isHttpProxyRunning());
        } finally {
            runtime.close();
        }
    }

    private ConfigData configForFlags(boolean enableHttp, boolean enableGateway, boolean enableSsh) {
        return ConfigData.defaults().toBuilder()
                .port(0)
                .gatewayLocalPort(0)
                .enableHttpProxy(enableHttp)
                .enableGatewayProxy(enableGateway)
                .sshWatcherEnabled(enableSsh)
                .sshPollInterval(Duration.ofSeconds(60))
                .logDir(tempDir)
                .build();
    }
}
