package com.nps.network;

import java.util.concurrent.TimeUnit;

/**
 * Blocking rate limiter that spaces probe dispatches at a fixed interval.
 * Callers block rather than queue, which provides natural backpressure without
 * unbounded buffering. A rate of zero means unlimited.
 */
public final class RateLimiter {

    private final long intervalNanos;
    private long nextSlotNanos;
    private volatile boolean cancelled;

    public RateLimiter(int permitsPerSecond) {
        if (permitsPerSecond < 0) {
            throw new IllegalArgumentException("rate must be >= 0");
        }
        this.intervalNanos = permitsPerSecond == 0
                ? 0L
                : Math.max(1L, 1_000_000_000L / permitsPerSecond);
        this.nextSlotNanos = System.nanoTime();
    }

    public boolean unlimited() {
        return intervalNanos == 0L;
    }

    public int permitsPerSecond() {
        return intervalNanos == 0L ? 0 : (int) Math.max(1L, 1_000_000_000L / intervalNanos);
    }

    /** Acquire one probe slot, blocking until the next slot is due. */
    public void acquire() throws InterruptedException {
        if (intervalNanos == 0L) {
            return;
        }
        long waitNanos;
        synchronized (this) {
            long now = System.nanoTime();
            long slot = Math.max(now, nextSlotNanos);
            nextSlotNanos = slot + intervalNanos;
            waitNanos = slot - now;
        }
        if (waitNanos > 0) {
            long millis = waitNanos / 1_000_000L;
            int nanos = (int) (waitNanos % 1_000_000L);
            TimeUnit.MILLISECONDS.sleep(millis);
            if (nanos > 0) {
                TimeUnit.NANOSECONDS.sleep(nanos);
            }
        }
        if (cancelled) {
            throw new InterruptedException("rate limiter cancelled");
        }
    }

    public void cancel() {
        cancelled = true;
    }
}
