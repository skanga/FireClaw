package com.jproxy.server.mitm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CertificateHelperTest {
    @TempDir
    Path tempDir;

    @Test
    void createRootCertificateBuildsSelfSignedCaInKeyStore() throws Exception {
        Authority authority = testAuthority();

        KeyStore keyStore = CertificateHelper.createRootCertificate(authority, "PKCS12");

        assertTrue(keyStore.containsAlias(authority.alias()));
        assertTrue(keyStore.isKeyEntry(authority.alias()));

        X509Certificate cert = assertInstanceOf(X509Certificate.class, keyStore.getCertificate(authority.alias()));
        assertEquals(cert.getSubjectX500Principal(), cert.getIssuerX500Principal());
        assertTrue(cert.getSubjectX500Principal().getName().contains("CN=" + authority.commonName()));
        assertTrue(cert.getBasicConstraints() >= 0);
    }

    @Test
    void getTrustManagersIncludesCreatedRootCertificate() throws Exception {
        Authority authority = testAuthority();
        KeyStore keyStore = CertificateHelper.createRootCertificate(authority, "PKCS12");
        X509Certificate rootCert = assertInstanceOf(X509Certificate.class, keyStore.getCertificate(authority.alias()));

        TrustManager[] trustManagers = CertificateHelper.getTrustManagers(keyStore);

        assertTrue(trustManagers.length > 0);
        X509TrustManager x509TrustManager = Arrays.stream(trustManagers)
                .filter(X509TrustManager.class::isInstance)
                .map(X509TrustManager.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(x509TrustManager);

        boolean includesRoot = Arrays.stream(x509TrustManager.getAcceptedIssuers())
                .anyMatch(issuer ->
                        issuer.getSerialNumber().equals(rootCert.getSerialNumber())
                                && issuer.getSubjectX500Principal().equals(rootCert.getSubjectX500Principal()));
        assertTrue(includesRoot);
    }

    private Authority testAuthority() {
        return new Authority(
                tempDir.toFile(),
                "unit-test-ca",
                "changeit".toCharArray(),
                "JProxy Unit Test CA",
                "JProxy",
                "Testing",
                "JProxy",
                "Testing");
    }
}
