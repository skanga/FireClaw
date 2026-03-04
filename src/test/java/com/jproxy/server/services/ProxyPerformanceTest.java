package com.jproxy.server.services;

import com.jproxy.server.config.ConfigData;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.net.ConnectException;
import java.net.Proxy;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("perf")
class ProxyPerformanceTest {
    @TempDir
    Path tempDir;

    private ProxyServer proxy;
    private MockWebServer upstream;

    @AfterEach
    void tearDown() {
        try {
            if (upstream != null) {
                upstream.shutdown();
            }
        } catch (Exception ignored) {
        }
        if (proxy != null) {
            proxy.close();
        }
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    void handlesThreeHundredConcurrentHttpRequestsWithinLatencyBudget() throws Exception {
        int requestCount = 300;

        upstream = new MockWebServer();
        upstream.setDispatcher(new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                return new MockResponse().setBody("ok");
            }
        });
        upstream.start();

        ConfigData configData = perfConfig(tempDir.resolve("certs"), tempDir.resolve("logs"), requestCount * 4);
        proxy = new ProxyServer(configData);
        proxy.start();

        OkHttpClient client = new OkHttpClient.Builder()
                .proxy(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", proxy.getPort())))
                .connectTimeout(Duration.ofSeconds(5))
                .readTimeout(Duration.ofSeconds(10))
                .callTimeout(Duration.ofSeconds(15))
                .build();

        ExecutorService workers = Executors.newFixedThreadPool(requestCount);
        AtomicInteger inFlight = new AtomicInteger();
        AtomicInteger peakInFlight = new AtomicInteger();
        CountDownLatch ready = new CountDownLatch(requestCount);
        CountDownLatch start = new CountDownLatch(1);
        long startedAt = 0L;
        long elapsedMs;
        List<Future<Integer>> futures = new ArrayList<>(requestCount);
        try {
            startedAt = System.nanoTime();
            for (int i = 0; i < requestCount; i++) {
                String url = upstream.url("/perf/" + i).toString();
                futures.add(workers.submit(callTask(client, url, inFlight, peakInFlight, ready, start)));
            }
            assertTrue(ready.await(15, TimeUnit.SECONDS), "workers did not become ready in time");
            start.countDown();

            int okCount = 0;
            for (Future<Integer> future : futures) {
                int statusCode = future.get(20, TimeUnit.SECONDS);
                if (statusCode == 200) {
                    okCount++;
                }
            }
            assertEquals(requestCount, okCount);
        } finally {
            workers.shutdownNow();
            workers.awaitTermination(5, TimeUnit.SECONDS);
            elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt);
        }

        assertTrue(upstream.getRequestCount() >= requestCount);
        assertTrue(peakInFlight.get() >= 200, "peakInFlight=" + peakInFlight.get());
        assertTrue(elapsedMs <= 30_000L, "elapsedMs=" + elapsedMs);
    }

    private static Callable<Integer> callTask(
            OkHttpClient client,
            String url,
            AtomicInteger inFlight,
            AtomicInteger peakInFlight,
            CountDownLatch ready,
            CountDownLatch start
    ) {
        return () -> {
            int current = inFlight.incrementAndGet();
            peakInFlight.accumulateAndGet(current, Math::max);
            ready.countDown();
            try {
                start.await(15, TimeUnit.SECONDS);
                for (int attempt = 0; attempt < 10; attempt++) {
                    Request request = new Request.Builder().url(url).build();
                    try (Response response = client.newCall(request).execute()) {
                        int code = response.code();
                        if (code == 200) {
                            return code;
                        }
                        if (code < 500 || attempt == 9) {
                            return code;
                        }
                    } catch (ConnectException connectRefused) {
                        if (attempt == 9) {
                            throw connectRefused;
                        }
                    }
                    Thread.sleep(25L * (attempt + 1));
                }
                throw new IllegalStateException("unreachable");
            } finally {
                inFlight.decrementAndGet();
            }
        };
    }

    private static ConfigData perfConfig(Path certDir, Path logDir, int maxConcurrentConnections) {
        ConfigData defaults = ConfigData.defaults();
        return new ConfigData(
                0,
                defaults.gatewayLocalPort(),
                defaults.gatewayTargetPort(),
                true,
                false,
                defaults.allowRemoteClients(),
                maxConcurrentConnections,
                certDir,
                defaults.caCommonName(),
                defaults.caAlias(),
                defaults.caPassword(),
                defaults.caOrganization(),
                defaults.caOrganizationalUnitName(),
                defaults.certOrganization(),
                defaults.certOrganizationalUnitName(),
                defaults.idleTimeout(),
                defaults.connectTimeout(),
                defaults.logLevel(),
                logDir,
                defaults.maxScanBytes(),
                defaults.scanOverlapBytes(),
                defaults.dedupWindow(),
                defaults.appLogMaxBytes(),
                defaults.appLogBackups(),
                defaults.threatLogMaxBytes(),
                defaults.threatLogBackups(),
                false,
                defaults.insecureUpstreamTls(),
                defaults.requestRewriteRules(),
                false,
                defaults.sshPollInterval()
        );
    }
}
