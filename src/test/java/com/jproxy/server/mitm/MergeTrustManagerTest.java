package com.jproxy.server.mitm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Field;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MergeTrustManagerTest {
    @TempDir
    Path tempDir;

    @Test
    void getAcceptedIssuersContainsCustomRootFromAddedTrustStore() throws Exception {
        Authority authority = testAuthority();
        KeyStore keyStore = CertificateHelper.createRootCertificate(authority, "PKCS12");
        X509Certificate rootCert = assertInstanceOf(X509Certificate.class, keyStore.getCertificate(authority.alias()));

        MergeTrustManager trustManager = new MergeTrustManager(keyStore);

        boolean includesCustomRoot = Arrays.stream(trustManager.getAcceptedIssuers())
                .anyMatch(issuer ->
                        issuer.getSerialNumber().equals(rootCert.getSerialNumber())
                                && issuer.getSubjectX500Principal().equals(rootCert.getSubjectX500Principal()));
        assertTrue(includesCustomRoot);
    }

    @Test
    void checkClientTrustedFallsBackToAddedTrustStore() throws Exception {
        Authority authority = testAuthority();
        KeyStore keyStore = CertificateHelper.createRootCertificate(authority, "PKCS12");
        X509Certificate rootCert = assertInstanceOf(X509Certificate.class, keyStore.getCertificate(authority.alias()));
        MergeTrustManager trustManager = new MergeTrustManager(keyStore);

        assertDoesNotThrow(() -> trustManager.checkClientTrusted(new X509Certificate[]{rootCert}, "RSA"));
    }

    @Test
    void rejectsMissingTrustStore() {
        assertThrows(IllegalArgumentException.class, () -> new MergeTrustManager(null));
    }

    @Test
    void checkServerTrustedUsesAddedThenFallsBackToJava() throws Exception {
        MergeTrustManager trustManager = new MergeTrustManager(emptyKeyStore());
        RecordingTrustManager added = new RecordingTrustManager(true, false);
        RecordingTrustManager java = new RecordingTrustManager(false, false);
        injectTrustManagers(trustManager, added, java);

        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[0], "RSA"));
        assertEquals(1, added.serverChecks.get());
        assertEquals(1, java.serverChecks.get());
    }

    @Test
    void checkServerTrustedSkipsJavaWhenAddedSucceeds() throws Exception {
        MergeTrustManager trustManager = new MergeTrustManager(emptyKeyStore());
        RecordingTrustManager added = new RecordingTrustManager(false, false);
        RecordingTrustManager java = new RecordingTrustManager(false, false);
        injectTrustManagers(trustManager, added, java);

        assertDoesNotThrow(() -> trustManager.checkServerTrusted(new X509Certificate[0], "RSA"));
        assertEquals(1, added.serverChecks.get());
        assertEquals(0, java.serverChecks.get());
    }

    @Test
    void checkClientTrustedPrefersJavaThenFallsBackToAdded() throws Exception {
        MergeTrustManager trustManager = new MergeTrustManager(emptyKeyStore());
        RecordingTrustManager added = new RecordingTrustManager(false, false);
        RecordingTrustManager java = new RecordingTrustManager(false, true);
        injectTrustManagers(trustManager, added, java);

        assertDoesNotThrow(() -> trustManager.checkClientTrusted(new X509Certificate[0], "RSA"));
        assertEquals(1, java.clientChecks.get());
        assertEquals(1, added.clientChecks.get());
    }

    @Test
    void checkClientTrustedStopsAtJavaWhenTrusted() throws Exception {
        MergeTrustManager trustManager = new MergeTrustManager(emptyKeyStore());
        RecordingTrustManager added = new RecordingTrustManager(false, false);
        RecordingTrustManager java = new RecordingTrustManager(false, false);
        injectTrustManagers(trustManager, added, java);

        assertDoesNotThrow(() -> trustManager.checkClientTrusted(new X509Certificate[0], "RSA"));
        assertEquals(1, java.clientChecks.get());
        assertEquals(0, added.clientChecks.get());
    }

    private Authority testAuthority() {
        return new Authority(
                tempDir.toFile(),
                "merge-ca",
                "changeit".toCharArray(),
                "JProxy MergeTrustManager Test CA",
                "JProxy",
                "Testing",
                "JProxy",
                "Testing");
    }

    private static KeyStore emptyKeyStore() throws Exception {
        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null);
        return keyStore;
    }

    private static void injectTrustManagers(
            MergeTrustManager target,
            RecordingTrustManager added,
            RecordingTrustManager java
    ) throws Exception {
        Field addedField = MergeTrustManager.class.getDeclaredField("addedTm");
        addedField.setAccessible(true);
        addedField.set(target, added);

        Field javaField = MergeTrustManager.class.getDeclaredField("javaTm");
        javaField.setAccessible(true);
        javaField.set(target, java);
    }

    private static final class RecordingTrustManager implements javax.net.ssl.X509TrustManager {
        private final boolean failServer;
        private final boolean failClient;
        private final AtomicInteger serverChecks = new AtomicInteger(0);
        private final AtomicInteger clientChecks = new AtomicInteger(0);

        private RecordingTrustManager(boolean failServer, boolean failClient) {
            this.failServer = failServer;
            this.failClient = failClient;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws java.security.cert.CertificateException {
            clientChecks.incrementAndGet();
            if (failClient) {
                throw new java.security.cert.CertificateException("client trust failed");
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws java.security.cert.CertificateException {
            serverChecks.incrementAndGet();
            if (failServer) {
                throw new java.security.cert.CertificateException("server trust failed");
            }
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
