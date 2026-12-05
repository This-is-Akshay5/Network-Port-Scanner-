package com.nps.scanner;

import java.time.Duration;
import java.util.function.LongSupplier;

/**
 * Monotonic elapsed time for scan progress.
 *
 * <p>Wall-clock {@link java.time.Instant} values are recorded for stored scan
 * metadata, but elapsed duration and ETA use a monotonic clock so a system clock
 * adjustment cannot make progress jump, stall or turn negative.
 */
public final class ElapsedTimer {

    private final LongSupplier nanos;
    private final long startNanos;

    public ElapsedTimer() {
        this(System::nanoTime);
    }

    /** Visible for tests: an explicit nano-time source. */
    ElapsedTimer(LongSupplier nanos) {
        this.nanos = nanos;
        this.startNanos = nanos.getAsLong();
    }

    public Duration elapsed() {
        long current = nanos.getAsLong();
        return Duration.ofNanos(Math.max(0L, current - startNanos));
    }
}
