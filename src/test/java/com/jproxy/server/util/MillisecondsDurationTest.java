package com.jproxy.server.util;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class MillisecondsDurationTest {
    @Test
    void elapsedMillisUsesInjectedTimeSource() {
        AtomicLong now = new AtomicLong(1_000L);
        MillisecondsDuration duration = new MillisecondsDuration(now::get);

        assertEquals(0L, duration.elapsedMillis());
        now.addAndGet(250L);
        assertEquals(250L, duration.elapsedMillis());
        assertEquals("250", duration.toString());
    }

    @Test
    void elapsedMillisCanUseExplicitStartTime() {
        AtomicLong now = new AtomicLong(1_000L);
        MillisecondsDuration duration = new MillisecondsDuration(now::get, 900L);

        assertEquals(100L, duration.elapsedMillis());
    }

    @Test
    void injectedTimeSourceIsRequired() {
        assertThrows(NullPointerException.class, () -> new MillisecondsDuration(null));
    }

    @Test
    void defaultConstructorStillReportsNumericElapsedTime() {
        MillisecondsDuration duration = new MillisecondsDuration();
        long value = Long.parseLong(duration.toString());
        assertTrue(value >= 0L);
    }
}
