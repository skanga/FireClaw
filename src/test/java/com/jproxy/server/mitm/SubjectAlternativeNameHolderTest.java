package com.jproxy.server.mitm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SubjectAlternativeNameHolderTest {
    @TempDir
    Path tempDir;

    @Test
    void fillIntoDoesNothingWhenHolderIsEmpty() throws Exception {
        SubjectAlternativeNameHolder holder = new SubjectAlternativeNameHolder();

        X509Certificate cert = issueLeafCertificate("empty-san.example", holder);

        assertNull(cert.getSubjectAlternativeNames());
    }

    @Test
    void addDomainAndIpAreIncludedInIssuedCertificate() throws Exception {
        SubjectAlternativeNameHolder holder = new SubjectAlternativeNameHolder();
        holder.addDomainName("api.example.com");
        holder.addIpAddress("127.0.0.1");

        X509Certificate cert = issueLeafCertificate("api.example.com", holder);

        Collection<List<?>> sans = cert.getSubjectAlternativeNames();
        assertNotNull(sans);
        assertTrue(containsSan(sans, 2, "api.example.com"));
        assertTrue(containsSan(sans, 7, "127.0.0.1"));
    }

    @Test
    void addAllSkipsMalformedEntriesAndKeepsValidOnes() throws Exception {
        SubjectAlternativeNameHolder holder = new SubjectAlternativeNameHolder();
        List<List<?>> entries = new ArrayList<>();
        entries.add(List.of(2, "one.example.com"));
        entries.add(List.of(7, "10.0.0.1"));
        entries.add(List.of(2));
        entries.add(List.of("bad-tag", "two.example.com"));
        entries.add(null);

        holder.addAll(entries);
        X509Certificate cert = issueLeafCertificate("one.example.com", holder);

        Collection<List<?>> sans = cert.getSubjectAlternativeNames();
        assertNotNull(sans);
        assertEquals(2, sans.size());
        assertTrue(containsSan(sans, 2, "one.example.com"));
        assertTrue(containsSan(sans, 7, "10.0.0.1"));
    }

    private X509Certificate issueLeafCertificate(String commonName, SubjectAlternativeNameHolder holder) throws Exception {
        Authority authority = authority();
        KeyStore root = CertificateHelper.createRootCertificate(authority, "PKCS12");
        X509Certificate caCert = (X509Certificate) root.getCertificate(authority.alias());
        PrivateKey caKey = (PrivateKey) root.getKey(authority.alias(), authority.password());

        KeyStore leaf = CertificateHelper.createServerCertificate(commonName, holder, authority, caCert, caKey);
        return (X509Certificate) leaf.getCertificate(authority.alias());
    }

    private Authority authority() {
        return new Authority(
                tempDir.toFile(),
                "san-test-ca",
                "changeit".toCharArray(),
                "JProxy SAN Test CA",
                "JProxy",
                "Testing",
                "JProxy",
                "Testing");
    }

    private static boolean containsSan(Collection<List<?>> sans, int expectedTag, String expectedValue) {
        return sans.stream().anyMatch(entry ->
                entry.size() >= 2
                        && expectedTag == (Integer) entry.get(0)
                        && expectedValue.equals(String.valueOf(entry.get(1))));
    }
}
