package com.jproxy.server.util;

import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Measures elapsed wall-clock time since construction.
 */
public final class MillisecondsDuration {
    private final LongSupplier currentTimeMillisSupplier;
    private final long startTimeMillis;

    /**
     * Creates a duration using {@link System#currentTimeMillis()} as the clock.
     */
    public MillisecondsDuration() {
        this(System::currentTimeMillis);
    }

    /**
     * Creates a duration using a custom millisecond time source.
     *
     * @param currentTimeMillisSupplier supplier for current wall-clock millis
     */
    public MillisecondsDuration(LongSupplier currentTimeMillisSupplier) {
        this(Objects.requireNonNull(currentTimeMillisSupplier, "currentTimeMillisSupplier"),
                currentTimeMillisSupplier.getAsLong());
    }

    /**
     * Creates a duration with custom time source and explicit start time.
     *
     * @param currentTimeMillisSupplier supplier for current wall-clock millis
     * @param startTimeMillis start time in millis since epoch
     */
    public MillisecondsDuration(LongSupplier currentTimeMillisSupplier, long startTimeMillis) {
        this.currentTimeMillisSupplier = Objects.requireNonNull(currentTimeMillisSupplier, "currentTimeMillisSupplier");
        this.startTimeMillis = startTimeMillis;
    }

    /**
     * Returns elapsed milliseconds since {@code startTimeMillis}.
     *
     * @return elapsed duration in milliseconds
     */
    public long elapsedMillis() {
        return currentTimeMillisSupplier.getAsLong() - startTimeMillis;
    }

    /**
     * Returns elapsed milliseconds since this instance was created.
     *
     * @return elapsed duration in milliseconds as decimal text
     */
    @Override
    public String toString() {
        return String.valueOf(elapsedMillis());
    }
}
