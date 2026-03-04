package com.jproxy.server.mitm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLEngine;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BouncyCastleSslEngineSourceTest {
    @TempDir
    Path tempDir;

    @Test
    void constructorCreatesRootCaMaterialWhenMissing() throws Exception {
        Authority authority = authority("mitm-ca");

        BouncyCastleSslEngineSource source = new BouncyCastleSslEngineSource(authority, false, true);

        assertNotNull(source.newSslEngine());
        assertTrue(Files.exists(authority.aliasFile(".p12").toPath()));
        assertTrue(Files.exists(authority.aliasFile(".pem").toPath()));
    }

    @Test
    void constructorReusesExistingRootCaMaterial() throws Exception {
        Authority authority = authority("mitm-ca");
        new BouncyCastleSslEngineSource(authority, false, true);

        Path p12 = authority.aliasFile(".p12").toPath();
        Path pem = authority.aliasFile(".pem").toPath();
        long p12Modified = Files.getLastModifiedTime(p12).toMillis();
        long pemModified = Files.getLastModifiedTime(pem).toMillis();

        new BouncyCastleSslEngineSource(authority, false, true);

        assertEquals(p12Modified, Files.getLastModifiedTime(p12).toMillis());
        assertEquals(pemModified, Files.getLastModifiedTime(pem).toMillis());
    }

    @Test
    void remoteSslEngineUsesClientModeAndHttpsEndpointIdentification() throws Exception {
        BouncyCastleSslEngineSource source = new BouncyCastleSslEngineSource(authority("mitm-ca"), false, true);

        SSLEngine engine = source.newSslEngine("example.com", 443);

        assertTrue(engine.getUseClientMode());
        assertEquals("HTTPS", engine.getSSLParameters().getEndpointIdentificationAlgorithm());
    }

    @Test
    void createCertForHostRejectsNullArguments() throws Exception {
        BouncyCastleSslEngineSource source = new BouncyCastleSslEngineSource(authority("mitm-ca"), false, true);
        SubjectAlternativeNameHolder sans = new SubjectAlternativeNameHolder();

        assertThrows(IllegalArgumentException.class, () -> source.createCertForHost(null, sans));
        assertThrows(IllegalArgumentException.class, () -> source.createCertForHost("example.com", null));
    }

    @Test
    void createCertForHostCachesSslContextPerCommonName() throws Exception {
        BouncyCastleSslEngineSource source = new BouncyCastleSslEngineSource(authority("mitm-ca"), false, true);
        SubjectAlternativeNameHolder sans = new SubjectAlternativeNameHolder();
        sans.addDomainName("example.com");

        SSLEngine first = source.createCertForHost("example.com", sans);
        SSLEngine second = source.createCertForHost("example.com", sans);
        SSLEngine third = source.createCertForHost("api.example.com", sans);

        assertNotNull(first);
        assertNotNull(second);
        assertNotNull(third);

        Map<?, ?> contexts = serverSslContexts(source);
        assertEquals(2, contexts.size());
        assertTrue(contexts.containsKey("example.com"));
        assertTrue(contexts.containsKey("api.example.com"));
    }

    @Test
    void initializeServerCertificatesExportsKeyAndCertPemFiles() throws Exception {
        Authority authority = authority("mitm-ca");
        BouncyCastleSslEngineSource source = new BouncyCastleSslEngineSource(authority, false, true);
        SubjectAlternativeNameHolder sans = new SubjectAlternativeNameHolder();
        sans.addDomainName("example.com");

        source.initializeServerCertificates("example.com", sans);

        Path keyFile = authority.aliasFile("-example.com-key.pem").toPath();
        Path certFile = authority.aliasFile("-example.com-cert.pem").toPath();
        assertTrue(Files.exists(keyFile));
        assertTrue(Files.exists(certFile));
        String keyText = Files.readString(keyFile, StandardCharsets.US_ASCII);
        String certText = Files.readString(certFile, StandardCharsets.US_ASCII);
        assertTrue(keyText.contains("BEGIN"));
        assertTrue(certText.contains("BEGIN CERTIFICATE"));
    }

    @Test
    void supportsTrustAllModeWithoutSendingClientCertificates() throws Exception {
        BouncyCastleSslEngineSource source = new BouncyCastleSslEngineSource(authority("mitm-ca"), true, false);

        SSLEngine engine = source.newSslEngine("example.com", 443);

        assertTrue(engine.getUseClientMode());
        assertEquals("HTTPS", engine.getSSLParameters().getEndpointIdentificationAlgorithm());
        assertFalse(engine.getEnabledCipherSuites().length == 0);
    }

    @Test
    void createCertForHostEvictsLeastRecentlyUsedContextWhenCacheIsBounded() throws Exception {
        BouncyCastleSslEngineSource source = new BouncyCastleSslEngineSource(authority("mitm-ca"), false, true, 2);
        SubjectAlternativeNameHolder sans = new SubjectAlternativeNameHolder();
        sans.addDomainName("example.com");

        source.createCertForHost("a.example.com", sans);
        source.createCertForHost("b.example.com", sans);
        // Touch "a" so "b" becomes LRU entry.
        source.createCertForHost("a.example.com", sans);
        source.createCertForHost("c.example.com", sans);

        Map<?, ?> contexts = serverSslContexts(source);
        assertEquals(2, contexts.size());
        assertTrue(contexts.containsKey("a.example.com"));
        assertTrue(contexts.containsKey("c.example.com"));
        assertFalse(contexts.containsKey("b.example.com"));
    }

    @Test
    void rejectsNonPositiveServerContextCacheSize() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new BouncyCastleSslEngineSource(authority("mitm-ca"), false, true, 0)
        );
    }

    private Authority authority(String alias) {
        return new Authority(
                tempDir.toFile(),
                alias,
                "changeit".toCharArray(),
                "JProxy Unit Test CA",
                "JProxy",
                "Testing",
                "JProxy",
                "Testing");
    }

    private static Map<?, ?> serverSslContexts(BouncyCastleSslEngineSource source) throws Exception {
        Field field = BouncyCastleSslEngineSource.class.getDeclaredField("serverSSLContexts");
        field.setAccessible(true);
        return (Map<?, ?>) field.get(source);
    }
}
