package com.jproxy.server.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HashUtilsTest {
    @Test
    void sha256HexMatchesKnownVector() {
        String hash = HashUtils.sha256Hex("hello");

        assertEquals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", hash);
        assertEquals(64, hash.length());
        assertTrue(hash.matches("[0-9a-f]+"));
    }

    @Test
    void sha256HexWrapsUnexpectedErrors() {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> HashUtils.sha256Hex(null)
        );

        assertTrue(exception.getMessage().contains("Unable to hash PID metadata"));
        assertInstanceOf(NullPointerException.class, exception.getCause());
    }
}
