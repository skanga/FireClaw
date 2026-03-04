package com.jproxy.server.util;

/**
 * JVM/runtime environment helpers.
 */
public final class JvmUtils {
    private JvmUtils() {
    }

    /**
     * Uses the non-portable {@code sun.arch.data.model} property to identify
     * whether the current JVM is explicitly 32-bit.
     *
     * @return {@code true} when the property is present and equals 32
     */
    public static boolean is32BitJvm() {
        Integer bits = Integer.getInteger("sun.arch.data.model");
        return bits != null && bits == 32;
    }
}
