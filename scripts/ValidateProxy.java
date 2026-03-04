import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

public final class ValidateProxy {
    private ValidateProxy() {
    }

    public static void main(String[] args) throws Exception {
        Config config = Config.parse(args);

        System.out.println("MITM validation with proxy CA (OK Http Client)...");
        X509TrustManager trustManager = loadTrustManager(config.caCertPath);
        int mitmCode = requestHttpCode(config, trustManager);
        ensureSuccess(mitmCode, "MITM");
        System.out.println("PASS: mitm HTTP " + mitmCode);
        System.out.println("Validation succeeded.");
    }

    private static int requestHttpCode(Config config, X509TrustManager trustManager) throws Exception {
        Instant deadline = Instant.now().plusSeconds(Math.max(1, config.startupTimeoutSeconds));
        IOException lastConnectError = null;
        while (Instant.now().isBefore(deadline)) {
            try {
                return requestHttpCodeOnce(config, trustManager);
            } catch (IOException e) {
                if (!isConnectRefused(e)) {
                    throw e;
                }
                lastConnectError = e;
                Thread.sleep(200);
            }
        }
        if (lastConnectError != null) {
            throw lastConnectError;
        }
        throw new IllegalStateException("timed out waiting for proxy connection to succeed");
    }

    private static int requestHttpCodeOnce(Config config, X509TrustManager trustManager) throws IOException {
        Proxy proxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress(config.proxyHost, config.proxyPort));
        OkHttpClient.Builder builder = new OkHttpClient.Builder().proxy(proxy);
        if (trustManager != null) {
            SSLContext sslContext;
            try {
                sslContext = SSLContext.getInstance("TLS");
                sslContext.init(null, new TrustManager[]{trustManager}, new SecureRandom());
            } catch (Exception e) {
                throw new IOException("failed to build MITM SSL context", e);
            }
            builder.sslSocketFactory(sslContext.getSocketFactory(), trustManager);
        }

        OkHttpClient client = builder.build();
        Request request = new Request.Builder().url(config.targetUrl).build();
        try (Response response = client.newCall(request).execute()) {
            return response.code();
        }
    }

    private static boolean isConnectRefused(Throwable throwable) {
        Throwable current = throwable;
        while (current != null) {
            if (current instanceof ConnectException) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private static X509TrustManager loadTrustManager(Path caCertPath) throws Exception {
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        Collection<? extends Certificate> certificates;
        try (var in = Files.newInputStream(caCertPath)) {
            certificates = certificateFactory.generateCertificates(in);
        }
        if (certificates.isEmpty()) {
            throw new IllegalArgumentException("No certificates found in " + caCertPath);
        }

        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null);
        int index = 0;
        for (Certificate cert : certificates) {
            keyStore.setCertificateEntry("jproxy-ca-" + index, cert);
            index++;
        }

        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(keyStore);
        for (TrustManager manager : tmf.getTrustManagers()) {
            if (manager instanceof X509TrustManager x509TrustManager) {
                return x509TrustManager;
            }
        }
        throw new IllegalStateException("No X509TrustManager available for " + caCertPath);
    }

    private static void ensureSuccess(int statusCode, String mode) {
        if (statusCode < 200 || statusCode >= 400) {
            throw new IllegalStateException(mode + " check failed: HTTP " + statusCode + " via proxy");
        }
    }

    private static final class Config {
        private final Path jarPath;
        private final String proxyHost;
        private final int proxyPort;
        private final String targetUrl;
        private final Path caCertPath;
        private final int startupTimeoutSeconds;

        private Config(
                Path jarPath,
                String proxyHost,
                int proxyPort,
                String targetUrl,
                Path caCertPath,
                int startupTimeoutSeconds
        ) {
            this.jarPath = jarPath;
            this.proxyHost = proxyHost;
            this.proxyPort = proxyPort;
            this.targetUrl = targetUrl;
            this.caCertPath = caCertPath;
            this.startupTimeoutSeconds = startupTimeoutSeconds;
        }

        private static Config parse(String[] args) {
            Path jarPath = Path.of("target", "JProxy-0.0.1.jar");
            String proxyHost = "127.0.0.1";
            int proxyPort = 8888;
            String targetUrl = "https://example.com";
            Path caCertPath = Path.of("../certs", "jproxy-mitm.pem");
            int startupTimeoutSeconds = 20;

            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                if (!arg.startsWith("--")) {
                    throw new IllegalArgumentException("Unsupported argument: " + arg);
                }
                String key = arg.substring(2).toLowerCase(Locale.ROOT);
                String value = nextValue(args, i, arg);
                i++;
                switch (key) {
                    case "jar-path" -> jarPath = Path.of(value);
                    case "proxy-host" -> proxyHost = value;
                    case "proxy-port" -> proxyPort = Integer.parseInt(value);
                    case "target-url" -> targetUrl = value;
                    case "ca-cert-path" -> caCertPath = Path.of(value);
                    case "startup-timeout-seconds" -> startupTimeoutSeconds = Integer.parseInt(value);
                    default -> throw new IllegalArgumentException("Unknown option: " + arg);
                }
            }

            return new Config(
                    jarPath,
                    Objects.requireNonNull(proxyHost, "proxyHost"),
                    proxyPort,
                    Objects.requireNonNull(targetUrl, "targetUrl"),
                    Objects.requireNonNull(caCertPath, "caCertPath"),
                    startupTimeoutSeconds
            );
        }

        private static String nextValue(String[] args, int index, String optionName) {
            if (index + 1 >= args.length) {
                throw new IllegalArgumentException("Missing value for " + optionName);
            }
            return args[index + 1];
        }
    }
}
