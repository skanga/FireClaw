package com.jproxy.server.mitm;

import java.security.cert.Certificate;
import java.security.cert.X509Certificate;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.security.auth.x500.X500Principal;

import org.littleshoot.proxy.MitmManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.jproxy.server.util.HostUtils;

import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpMethod;

import java.net.URI;
import java.security.cert.CertificateParsingException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * MitmManager that uses the common name and subject alternative names from the upstream
 * certificate to create a dynamic certificate with it.
 */
public class CertificateSniffingMitmManager implements MitmManager {

    private static final Logger LOGGER = LoggerFactory
            .getLogger(CertificateSniffingMitmManager.class);

    private final BouncyCastleSslEngineSource sslEngineSource;

    public CertificateSniffingMitmManager(Authority authority)
            throws RootCertificateException {
        this(authority, false);
    }

    public CertificateSniffingMitmManager(Authority authority, boolean trustAllServers)
            throws RootCertificateException {
        try {
            sslEngineSource = new BouncyCastleSslEngineSource(authority, trustAllServers,
                    true);
        } catch (final Exception e) {
            throw new RootCertificateException(
                    "Errors during assembling root CA.", e);
        }
    }

    public SSLEngine serverSslEngine(String peerHost, int peerPort) {
        return sslEngineSource.newSslEngine(peerHost, peerPort);
    }

    public SSLEngine serverSslEngine() {
        return sslEngineSource.newSslEngine();
    }

    public SSLEngine clientSslEngineFor(HttpRequest httpRequest, SSLSession serverSslSession) {
        try {
            X509Certificate upstreamCert = getCertificateFromSession(serverSslSession);
            // TODO: persist upstream cert metadata for later audit/debug workflows.
            String requestedHost = requestedHost(httpRequest);
            List<String> dnsSans = subjectAlternativeNames(upstreamCert, GeneralNameType.DNS);
            List<String> ipSans = subjectAlternativeNames(upstreamCert, GeneralNameType.IP);
            String commonName = getCommonName(upstreamCert).orElse(null);
            String hostIdentity = resolveHostIdentity(requestedHost, dnsSans, ipSans, commonName);
            if (hostIdentity == null || hostIdentity.isBlank()) {
                throw new IllegalStateException("Unable to determine host identity from certificate and request");
            }

            SubjectAlternativeNameHolder san = new SubjectAlternativeNameHolder();
            // Preserve upstream SANs so browser hostname validation still succeeds
            // against the dynamically minted certificate.
            san.addAll(upstreamCert.getSubjectAlternativeNames());

            LOGGER.debug("Subject Alternative Names: {}", san);
            return sslEngineSource.createCertForHost(hostIdentity, san);

        } catch (Exception e) {
            throw new FakeCertificateException(
                    "Creation dynamic certificate failed", e);
        }
    }

    private X509Certificate getCertificateFromSession(SSLSession sslSession)
            throws SSLPeerUnverifiedException {
        Certificate[] peerCerts = sslSession.getPeerCertificates();
        Certificate peerCert = peerCerts[0];
        if (peerCert instanceof java.security.cert.X509Certificate) {
            return (java.security.cert.X509Certificate) peerCert;
        }
        throw new IllegalStateException(
                "Required java.security.cert.X509Certificate, found: "
                        + peerCert);
    }

    private Optional<String> getCommonName(X509Certificate c) {
        String dn = c.getSubjectX500Principal().getName(X500Principal.RFC2253);
        LOGGER.debug("Subject DN principal name: {}", dn);
        try {
            for (Rdn rdn : new LdapName(dn).getRdns()) {
                if ("CN".equalsIgnoreCase(rdn.getType())) {
                    String result = String.valueOf(rdn.getValue());
                    LOGGER.debug("Common Name: {}", result);
                    if (!result.isBlank()) {
                        return Optional.of(result);
                    }
                }
            }
        } catch (InvalidNameException e) {
            throw new IllegalStateException("Invalid Subject DN: " + dn, e);
        }
        return Optional.empty();
    }

    private static String requestedHost(HttpRequest httpRequest) {
        if (httpRequest == null) {
            return "";
        }

        String uri = httpRequest.uri();
        if (httpRequest.method() == HttpMethod.CONNECT) {
            return HostUtils.extractHostFromAuthority(uri);
        }

        try {
            URI parsed = URI.create(uri);
            if (parsed.getHost() != null && !parsed.getHost().isBlank()) {
                return parsed.getHost();
            }
        } catch (Exception ignored) {
            // Fall through to Host header parsing.
        }

        return HostUtils.extractHostFromAuthority(httpRequest.headers().get("Host"));
    }

    private static List<String> subjectAlternativeNames(X509Certificate certificate, int type)
            throws CertificateParsingException {
        Collection<List<?>> entries = certificate.getSubjectAlternativeNames();
        if (entries == null || entries.isEmpty()) {
            return List.of();
        }

        List<String> values = new ArrayList<>();
        for (List<?> entry : entries) {
            if (entry == null || entry.size() < 2 || !(entry.get(0) instanceof Number tag)) {
                continue;
            }
            if (tag.intValue() != type || entry.get(1) == null) {
                continue;
            }
            String value = String.valueOf(entry.get(1)).trim();
            if (!value.isEmpty()) {
                values.add(value);
            }
        }
        return List.copyOf(values);
    }

    private static String resolveHostIdentity(
            String requestedHost,
            List<String> dnsSans,
            List<String> ipSans,
            String commonName
    ) {
        String normalizedRequestedHost = normalizeHost(requestedHost);
        if (!normalizedRequestedHost.isEmpty()) {
            for (String dnsSan : dnsSans) {
                if (matchesDnsSan(normalizedRequestedHost, normalizeHost(dnsSan))) {
                    return normalizedRequestedHost;
                }
            }
            for (String ipSan : ipSans) {
                if (normalizeHost(ipSan).equals(normalizedRequestedHost)) {
                    return normalizedRequestedHost;
                }
            }
            if (commonName != null && normalizeHost(commonName).equals(normalizedRequestedHost)) {
                return normalizedRequestedHost;
            }
        }

        if (!dnsSans.isEmpty()) {
            return dnsSans.get(0);
        }
        if (!ipSans.isEmpty()) {
            return ipSans.get(0);
        }
        if (commonName != null && !commonName.isBlank()) {
            return commonName;
        }
        return null;
    }

    private static String normalizeHost(String value) {
        if (value == null) {
            return "";
        }
        String normalized = value.trim();
        if (normalized.startsWith("[") && normalized.endsWith("]") && normalized.length() > 2) {
            normalized = normalized.substring(1, normalized.length() - 1);
        }
        return normalized.toLowerCase(Locale.ROOT);
    }

    private static boolean matchesDnsSan(String host, String dnsSan) {
        if (host.equals(dnsSan)) {
            return true;
        }
        if (!dnsSan.startsWith("*.") || dnsSan.length() < 3) {
            return false;
        }
        String suffix = dnsSan.substring(1);
        return host.endsWith(suffix) && host.length() > suffix.length();
    }

    private static final class GeneralNameType {
        private static final int DNS = 2;
        private static final int IP = 7;

        private GeneralNameType() {
        }
    }
}
