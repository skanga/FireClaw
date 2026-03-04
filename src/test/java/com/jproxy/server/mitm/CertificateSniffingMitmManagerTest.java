package com.jproxy.server.mitm;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpVersion;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CertificateSniffingMitmManagerTest {
    @TempDir
    Path tempDir;

    @Test
    void constructorWrapsRootMaterialFailures() throws Exception {
        Path invalidDir = tempDir.resolve("not-a-directory");
        Files.writeString(invalidDir, "x");
        Authority authority = authority(invalidDir, "broken-ca");

        RootCertificateException exception = assertThrows(
                RootCertificateException.class,
                () -> new CertificateSniffingMitmManager(authority)
        );

        assertNotNull(exception.getCause());
    }

    @Test
    void clientSslEngineForBuildsDynamicEngineFromUpstreamCertificate() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate upstream = issueLeafCertificate(authority, "upstream.example.com");

        SSLEngine engine = manager.clientSslEngineFor(null, sessionWithPeerCertificates(upstream));

        assertNotNull(engine);
        Map<?, ?> contexts = cachedServerContexts(manager);
        assertTrue(contexts.containsKey("upstream.example.com"));
        assertEquals(1, contexts.size());
    }

    @Test
    void clientSslEngineForWrapsPeerVerificationFailures() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);

        FakeCertificateException exception = assertThrows(
                FakeCertificateException.class,
                () -> manager.clientSslEngineFor(null, sessionThatThrowsPeerUnverified())
        );

        assertInstanceOf(SSLPeerUnverifiedException.class, exception.getCause());
    }

    @Test
    void clientSslEngineForWrapsNonX509PeerCertificates() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);

        FakeCertificateException exception = assertThrows(
                FakeCertificateException.class,
                () -> manager.clientSslEngineFor(null, sessionWithPeerCertificates(new NonX509Certificate()))
        );

        assertInstanceOf(IllegalStateException.class, exception.getCause());
        assertTrue(exception.getCause().getMessage().contains("Required java.security.cert.X509Certificate"));
    }

    @Test
    void clientSslEngineForFailsWhenSubjectHasNoCommonName() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate noCnCert = certificateWithoutCommonName();

        FakeCertificateException exception = assertThrows(
                FakeCertificateException.class,
                () -> manager.clientSslEngineFor(null, sessionWithPeerCertificates(noCnCert))
        );

        assertInstanceOf(IllegalStateException.class, exception.getCause());
        assertTrue(exception.getCause().getMessage().contains("Unable to determine host identity"));
    }

    @Test
    void clientSslEngineForSupportsSanOnlyCertificateUsingRequestedHost() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate noCnWithSan = certificateWithoutCommonNameWithSan("san-only.example.com");

        DefaultHttpRequest connect = new DefaultHttpRequest(
                HttpVersion.HTTP_1_1,
                HttpMethod.CONNECT,
                "san-only.example.com:443"
        );
        SSLEngine engine = manager.clientSslEngineFor(connect, sessionWithPeerCertificates(noCnWithSan));

        assertNotNull(engine);
        Map<?, ?> contexts = cachedServerContexts(manager);
        assertTrue(contexts.containsKey("san-only.example.com"));
    }

    @Test
    void clientSslEngineForFallsBackToDnsSanWhenRequestHostMissing() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate noCnWithSan = certificateWithoutCommonNameWithSan("fallback.example.com");

        SSLEngine engine = manager.clientSslEngineFor(null, sessionWithPeerCertificates(noCnWithSan));

        assertNotNull(engine);
        Map<?, ?> contexts = cachedServerContexts(manager);
        assertTrue(contexts.containsKey("fallback.example.com"));
    }

    @Test
    void clientSslEngineForMatchesWildcardSanForRequestedHost() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate wildcardSan = certificateWithoutCommonNameWithWildcardSan("*.example.com");

        DefaultHttpRequest connect = new DefaultHttpRequest(
                HttpVersion.HTTP_1_1,
                HttpMethod.CONNECT,
                "api.example.com:443"
        );
        SSLEngine engine = manager.clientSslEngineFor(connect, sessionWithPeerCertificates(wildcardSan));

        assertNotNull(engine);
        Map<?, ?> contexts = cachedServerContexts(manager);
        assertTrue(contexts.containsKey("api.example.com"));
    }

    @Test
    void clientSslEngineForUsesIpSanForBracketedIpv6Authority() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate ipOnlySan = certificateWithoutCommonNameWithIpSan("2001:db8::1");

        DefaultHttpRequest connect = new DefaultHttpRequest(
                HttpVersion.HTTP_1_1,
                HttpMethod.CONNECT,
                "[2001:db8::1]:443"
        );
        SSLEngine engine = manager.clientSslEngineFor(connect, sessionWithPeerCertificates(ipOnlySan));

        assertNotNull(engine);
        Map<?, ?> contexts = cachedServerContexts(manager);
        assertTrue(contexts.keySet().stream()
                .map(String::valueOf)
                .anyMatch(key -> key.contains("2001:db8")));
    }

    @Test
    void clientSslEngineForFallsBackToIpSanWhenRequestHostMissing() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate ipOnlySan = certificateWithoutCommonNameWithIpSan("127.0.0.1");

        SSLEngine engine = manager.clientSslEngineFor(null, sessionWithPeerCertificates(ipOnlySan));

        assertNotNull(engine);
        Map<?, ?> contexts = cachedServerContexts(manager);
        assertTrue(contexts.containsKey("127.0.0.1"));
    }

    @Test
    void clientSslEngineForParsesConnectAuthorityWithUserInfoPrefix() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate sanCert = certificateWithoutCommonNameWithSan("userinfo.example.com");

        DefaultHttpRequest connect = new DefaultHttpRequest(
                HttpVersion.HTTP_1_1,
                HttpMethod.CONNECT,
                "user@userinfo.example.com:443"
        );
        SSLEngine engine = manager.clientSslEngineFor(connect, sessionWithPeerCertificates(sanCert));

        assertNotNull(engine);
        Map<?, ?> contexts = cachedServerContexts(manager);
        assertTrue(contexts.containsKey("userinfo.example.com"));
    }

    @Test
    void clientSslEngineForUsesHostHeaderFallbackWhenUriIsRelative() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate cnOnlyCert = issueLeafCertificateWithoutSan(authority, "header.example.com");

        DefaultHttpRequest request = new DefaultHttpRequest(
                HttpVersion.HTTP_1_1,
                HttpMethod.GET,
                "/relative/path"
        );
        request.headers().set("Host", "header.example.com:8443");
        SSLEngine engine = manager.clientSslEngineFor(request, sessionWithPeerCertificates(cnOnlyCert));

        assertNotNull(engine);
        Map<?, ?> contexts = cachedServerContexts(manager);
        assertTrue(contexts.containsKey("header.example.com"));
    }

    @Test
    void clientSslEngineForFallsBackToCommonNameWhenUriHostDoesNotMatch() throws Exception {
        Authority authority = authority(tempDir, "mitm-ca");
        CertificateSniffingMitmManager manager = new CertificateSniffingMitmManager(authority);
        X509Certificate cnOnlyCert = issueLeafCertificateWithoutSan(authority, "cn-only.example.com");

        DefaultHttpRequest request = new DefaultHttpRequest(
                HttpVersion.HTTP_1_1,
                HttpMethod.GET,
                "http://different.example.com/path"
        );
        SSLEngine engine = manager.clientSslEngineFor(request, sessionWithPeerCertificates(cnOnlyCert));

        assertNotNull(engine);
        Map<?, ?> contexts = cachedServerContexts(manager);
        assertTrue(contexts.containsKey("cn-only.example.com"));
    }

    private Authority authority(Path keyStoreDir, String alias) {
        return new Authority(
                keyStoreDir.toFile(),
                alias,
                "changeit".toCharArray(),
                "JProxy Manager Test CA",
                "JProxy",
                "Testing",
                "JProxy",
                "Testing");
    }

    private static X509Certificate issueLeafCertificate(Authority authority, String commonName) throws Exception {
        KeyStore root = CertificateHelper.createRootCertificate(authority, "PKCS12");
        Certificate caCert = root.getCertificate(authority.alias());
        PrivateKey caKey = (PrivateKey) root.getKey(authority.alias(), authority.password());

        SubjectAlternativeNameHolder san = new SubjectAlternativeNameHolder();
        san.addDomainName(commonName);
        san.addIpAddress("127.0.0.1");

        KeyStore leaf = CertificateHelper.createServerCertificate(commonName, san, authority, caCert, caKey);
        return (X509Certificate) leaf.getCertificate(authority.alias());
    }

    private static X509Certificate issueLeafCertificateWithoutSan(Authority authority, String commonName) throws Exception {
        KeyStore root = CertificateHelper.createRootCertificate(authority, "PKCS12");
        Certificate caCert = root.getCertificate(authority.alias());
        PrivateKey caKey = (PrivateKey) root.getKey(authority.alias(), authority.password());

        SubjectAlternativeNameHolder san = new SubjectAlternativeNameHolder();
        KeyStore leaf = CertificateHelper.createServerCertificate(commonName, san, authority, caCert, caKey);
        return (X509Certificate) leaf.getCertificate(authority.alias());
    }

    private static X509Certificate certificateWithoutCommonName() throws Exception {
        KeyPair keyPair = CertificateHelper.generateKeyPair(2048);
        X500Name subject = new X500Name("O=NoCommonName");
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject,
                BigInteger.valueOf(CertificateHelper.initRandomSerial()),
                new Date(System.currentTimeMillis() - 60_000),
                new Date(System.currentTimeMillis() + 86_400_000),
                subject,
                keyPair.getPublic()
        );
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSAEncryption")
                .setProvider(CertificateHelper.PROVIDER_NAME)
                .build(keyPair.getPrivate());
        return new JcaX509CertificateConverter()
                .setProvider(CertificateHelper.PROVIDER_NAME)
                .getCertificate(builder.build(signer));
    }

    private static X509Certificate certificateWithoutCommonNameWithSan(String sanDnsName) throws Exception {
        return certificateWithoutCommonNameWithGeneralNames(
                new GeneralName(GeneralName.dNSName, sanDnsName)
        );
    }

    private static X509Certificate certificateWithoutCommonNameWithWildcardSan(String wildcardSan) throws Exception {
        return certificateWithoutCommonNameWithGeneralNames(
                new GeneralName(GeneralName.dNSName, wildcardSan)
        );
    }

    private static X509Certificate certificateWithoutCommonNameWithIpSan(String ipSan) throws Exception {
        return certificateWithoutCommonNameWithGeneralNames(
                new GeneralName(GeneralName.iPAddress, ipSan)
        );
    }

    private static X509Certificate certificateWithoutCommonNameWithGeneralNames(GeneralName... sanEntries) throws Exception {
        KeyPair keyPair = CertificateHelper.generateKeyPair(2048);
        X500Name subject = new X500Name("O=NoCommonName");
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject,
                BigInteger.valueOf(CertificateHelper.initRandomSerial()),
                new Date(System.currentTimeMillis() - 60_000),
                new Date(System.currentTimeMillis() + 86_400_000),
                subject,
                keyPair.getPublic()
        );
        builder.addExtension(
                Extension.subjectAlternativeName,
                false,
                new GeneralNames(sanEntries)
        );
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSAEncryption")
                .setProvider(CertificateHelper.PROVIDER_NAME)
                .build(keyPair.getPrivate());
        return new JcaX509CertificateConverter()
                .setProvider(CertificateHelper.PROVIDER_NAME)
                .getCertificate(builder.build(signer));
    }

    private static SSLSession sessionWithPeerCertificates(Certificate... certs) {
        return (SSLSession) Proxy.newProxyInstance(
                SSLSession.class.getClassLoader(),
                new Class[]{SSLSession.class},
                (proxy, method, args) -> {
                    if ("getPeerCertificates".equals(method.getName())) {
                        return certs;
                    }
                    if ("toString".equals(method.getName())) {
                        return "sessionWithPeerCertificates";
                    }
                    return defaultValue(method.getReturnType());
                }
        );
    }

    private static SSLSession sessionThatThrowsPeerUnverified() {
        return (SSLSession) Proxy.newProxyInstance(
                SSLSession.class.getClassLoader(),
                new Class[]{SSLSession.class},
                (proxy, method, args) -> {
                    if ("getPeerCertificates".equals(method.getName())) {
                        throw new SSLPeerUnverifiedException("peer not verified");
                    }
                    if ("toString".equals(method.getName())) {
                        return "sessionThatThrowsPeerUnverified";
                    }
                    return defaultValue(method.getReturnType());
                }
        );
    }

    private static Object defaultValue(Class<?> type) {
        if (!type.isPrimitive()) {
            return null;
        }
        if (boolean.class.equals(type)) {
            return false;
        }
        if (byte.class.equals(type)) {
            return (byte) 0;
        }
        if (short.class.equals(type)) {
            return (short) 0;
        }
        if (int.class.equals(type)) {
            return 0;
        }
        if (long.class.equals(type)) {
            return 0L;
        }
        if (float.class.equals(type)) {
            return 0f;
        }
        if (double.class.equals(type)) {
            return 0d;
        }
        if (char.class.equals(type)) {
            return '\0';
        }
        return null;
    }

    private static Map<?, ?> cachedServerContexts(CertificateSniffingMitmManager manager) throws Exception {
        Field sourceField = CertificateSniffingMitmManager.class.getDeclaredField("sslEngineSource");
        sourceField.setAccessible(true);
        BouncyCastleSslEngineSource source = (BouncyCastleSslEngineSource) sourceField.get(manager);

        Field contextsField = BouncyCastleSslEngineSource.class.getDeclaredField("serverSSLContexts");
        contextsField.setAccessible(true);
        return (Map<?, ?>) contextsField.get(source);
    }

    private static final class NonX509Certificate extends Certificate {
        NonX509Certificate() {
            super("DUMMY");
        }

        @Override
        public byte[] getEncoded() {
            return new byte[0];
        }

        @Override
        public void verify(PublicKey key) {
        }

        @Override
        public void verify(PublicKey key, String sigProvider) {
        }

        @Override
        public String toString() {
            return "NonX509Certificate";
        }

        @Override
        public PublicKey getPublicKey() {
            return null;
        }
    }
}
