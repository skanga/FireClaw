package com.jproxy.server.mitm;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CertificateHelperHardeningTest {
    @Test
    void usesModernCryptoDefaults() throws Exception {
        int fakeKeySize = intConstant("FAKE_KEYSIZE");
        String secureRandomAlgorithm = stringConstant("SECURE_RANDOM_ALGORITHM");
        String fallbackProtocol = stringConstant("SSL_CONTEXT_FALLBACK_PROTOCOL");

        assertTrue(fakeKeySize >= 2048, "Leaf certificate key size must be at least 2048 bits");
        assertNotEquals("SHA1PRNG", secureRandomAlgorithm, "SHA1PRNG must not be used");
        assertNotEquals("TLSv1", fallbackProtocol, "Fallback protocol must not allow TLSv1");
    }

    private static int intConstant(String name) throws Exception {
        Field field = CertificateHelper.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.getInt(null);
    }

    private static String stringConstant(String name) throws Exception {
        Field field = CertificateHelper.class.getDeclaredField(name);
        field.setAccessible(true);
        return (String) field.get(null);
    }
}
