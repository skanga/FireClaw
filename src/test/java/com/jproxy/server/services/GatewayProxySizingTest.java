package com.jproxy.server.services;

import com.jproxy.server.config.ConfigData;
import com.jproxy.server.threat.ThreatLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Field;
import java.net.SocketException;
import java.nio.file.Path;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class GatewayProxySizingTest {
    @TempDir
    Path tempDir;

    @Test
    void builderClampsConnectionAndOverlapValues() throws Exception {
        try (ThreatLogger logger = new ThreatLogger(tempDir, Duration.ZERO)) {
            GatewayProxy proxy = GatewayProxy.builder(0, 443, logger, 64)
                    .maxConcurrentConnections(0)
                    .scanOverlapBytes(1000)
                    .build();
            try {
                assertEquals(1, reflectiveInt(proxy, "maxConcurrentConnections"));
                assertEquals(64, reflectiveInt(proxy, "scanOverlapBytes"));
            } finally {
                proxy.close();
            }
        }
    }

    @Test
    void builderClampsNegativeOverlapToZero() throws Exception {
        try (ThreatLogger logger = new ThreatLogger(tempDir, Duration.ZERO)) {
            GatewayProxy proxy = GatewayProxy.builder(0, 443, logger, 64)
                    .scanOverlapBytes(-5)
                    .build();
            try {
                assertEquals(0, reflectiveInt(proxy, "scanOverlapBytes"));
            } finally {
                proxy.close();
            }
        }
    }

    @Test
    void builderSanitizesConnectTimeoutNullNegativeAndLarge() throws Exception {
        try (ThreatLogger logger = new ThreatLogger(tempDir, Duration.ZERO)) {
            GatewayProxy nullTimeout = GatewayProxy.builder(0, 443, logger, 64)
                    .connectTimeout(null)
                    .build();
            GatewayProxy negativeTimeout = GatewayProxy.builder(0, 443, logger, 64)
                    .connectTimeout(Duration.ofMillis(-10))
                    .build();
            GatewayProxy largeTimeout = GatewayProxy.builder(0, 443, logger, 64)
                    .connectTimeout(Duration.ofDays(50))
                    .build();
            try {
                assertEquals(
                        (int) ConfigData.DEFAULT_CONNECT_TIMEOUT.toMillis(),
                        reflectiveInt(nullTimeout, "connectTimeoutMillis")
                );
                assertEquals(1, reflectiveInt(negativeTimeout, "connectTimeoutMillis"));
                assertEquals(Integer.MAX_VALUE, reflectiveInt(largeTimeout, "connectTimeoutMillis"));
            } finally {
                nullTimeout.close();
                negativeTimeout.close();
                largeTimeout.close();
            }
        }
    }

    @Test
    void builderSanitizesIoTimeoutNullNegativeAndLarge() throws Exception {
        try (ThreatLogger logger = new ThreatLogger(tempDir, Duration.ZERO)) {
            GatewayProxy nullTimeout = GatewayProxy.builder(0, 443, logger, 64)
                    .ioTimeout(null)
                    .build();
            GatewayProxy negativeTimeout = GatewayProxy.builder(0, 443, logger, 64)
                    .ioTimeout(Duration.ofMillis(-10))
                    .build();
            GatewayProxy largeTimeout = GatewayProxy.builder(0, 443, logger, 64)
                    .ioTimeout(Duration.ofDays(50))
                    .build();
            try {
                assertEquals(
                        (int) ConfigData.DEFAULT_IDLE_TIMEOUT.toMillis(),
                        reflectiveInt(nullTimeout, "ioTimeoutMillis")
                );
                assertEquals(1, reflectiveInt(negativeTimeout, "ioTimeoutMillis"));
                assertEquals(Integer.MAX_VALUE, reflectiveInt(largeTimeout, "ioTimeoutMillis"));
            } finally {
                nullTimeout.close();
                negativeTimeout.close();
                largeTimeout.close();
            }
        }
    }

    @Test
    void rejectsInvalidThreadPoolInvariant() {
        assertThrows(IllegalStateException.class, () -> GatewayProxy.ensureThreadPoolInvariant(3, 5));
        GatewayProxy.ensureThreadPoolInvariant(3, 6);
    }

    @Test
    void workerSizingHelpersRespectConnectionBounds() {
        int cwWhenZero = GatewayProxy.connectionWorkerThreadCount(0);
        int cwSmall = GatewayProxy.connectionWorkerThreadCount(3);
        int pwWhenZero = GatewayProxy.pipeWorkerThreadCount(0, 0);
        int pwSmall = GatewayProxy.pipeWorkerThreadCount(3, 1);

        assertEquals(1, cwWhenZero);
        assertTrue(cwSmall >= 1 && cwSmall <= 3);
        assertEquals(2, pwWhenZero);
        assertTrue(pwSmall >= 1 && pwSmall <= 6);
    }

    @Test
    void startIsIdempotentAndCloseResetsRuntimeState() throws Exception {
        try (ThreatLogger logger = new ThreatLogger(tempDir, Duration.ZERO)) {
            GatewayProxy proxy = GatewayProxy.builder(0, 443, logger, 64).build();
            proxy.start();
            int boundPort = proxy.getPort();
            assertTrue(boundPort > 0);
            assertTrue(proxy.isRunning());

            proxy.start();
            assertEquals(boundPort, proxy.getPort());

            proxy.close();
            assertEquals(0, proxy.getPort());
            assertFalse(proxy.isRunning());
        }
    }

    @Test
    void startFailureResetsStateWhenBindHostIsInvalid() throws Exception {
        try (ThreatLogger logger = new ThreatLogger(tempDir, Duration.ZERO)) {
            GatewayProxy proxy = GatewayProxy.builder(0, 443, logger, 64)
                    .bindHost("invalid host name !!!")
                    .build();
            try {
                assertThrows(SocketException.class, proxy::start);
                assertEquals(0, proxy.getPort());
                assertFalse(proxy.isRunning());
            } finally {
                proxy.close();
            }
        }
    }

    @Test
    void closePreservesInterruptStatusWhenJoinIsInterrupted() throws Exception {
        try (ThreatLogger logger = new ThreatLogger(tempDir, Duration.ZERO)) {
            GatewayProxy proxy = GatewayProxy.builder(0, 443, logger, 64).build();
            proxy.start();

            Thread.currentThread().interrupt();
            try {
                proxy.close();
                assertTrue(Thread.currentThread().isInterrupted());
            } finally {
                Thread.interrupted();
            }
        }
    }

    private static int reflectiveInt(Object target, String fieldName) throws Exception {
        Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        return field.getInt(target);
    }
}
