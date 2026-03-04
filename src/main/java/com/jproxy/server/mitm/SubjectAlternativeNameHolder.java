package com.jproxy.server.mitm;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.cert.CertIOException;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class SubjectAlternativeNameHolder {

    private static final Logger LOGGER = LoggerFactory.getLogger(SubjectAlternativeNameHolder.class);

    private final List<ASN1Encodable> sans = new ArrayList<>();

    public void addIpAddress(String ipAddress) {
        sans.add(new GeneralName(GeneralName.iPAddress, ipAddress));
    }

    public void addDomainName(String subjectAlternativeName) {
        sans.add(new GeneralName(GeneralName.dNSName, subjectAlternativeName));
    }

    public void fillInto(X509v3CertificateBuilder certGen)
            throws CertIOException {
        if (!sans.isEmpty()) {
            ASN1Encodable[] encodables = sans.toArray(new ASN1Encodable[0]);
            certGen.addExtension(Extension.subjectAlternativeName, false,
                    new DERSequence(encodables));
        }
    }

    public void addAll(Collection<List<?>> subjectAlternativeNames) {
        if (subjectAlternativeNames != null) {
            for (List<?> each : subjectAlternativeNames) {
                addSanEntry(each);
            }
        }
    }

    private void addSanEntry(List<?> nameEntry) {
        if (nameEntry == null || nameEntry.size() != 2) {
            LOGGER.debug("Skipping malformed SAN entry: {}", nameEntry);
            return;
        }
        try {
            int tag = ((Number) nameEntry.get(0)).intValue();
            String value = String.valueOf(nameEntry.get(1));
            sans.add(new GeneralName(tag, value));
        } catch (Exception e) {
            LOGGER.debug("Skipping unsupported SAN entry: {}", nameEntry, e);
        }
    }
}
