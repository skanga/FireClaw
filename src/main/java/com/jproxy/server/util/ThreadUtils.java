package com.jproxy.server.util;

/**
 * Thread-related helpers.
 */
public final class ThreadUtils {
    private ThreadUtils() {
    }

    /**
     * Sleeps for the requested duration and preserves interrupt status.
     *
     * @param millis sleep duration in milliseconds
     */
    public static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }
}
