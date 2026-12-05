package com.nps.network;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** The rate limiter must honour the configured spacing, including slow rates. */
class RateLimiterTest {

    @Test
    void lowRateSpacingIsNotShortenedByLongWaits() throws Exception {
        // 4 probes per second = 250 ms between probes. Three probes must take
        // about 500 ms; the old implementation skipped every other slot and
        // effectively doubled the rate.
        RateLimiter limiter = new RateLimiter(4);
        long start = System.nanoTime();
        limiter.acquire();
        limiter.acquire();
        limiter.acquire();
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        assertTrue(elapsedMs >= 450L,
                "three probes at 4/s must be spaced about 500 ms, took " + elapsedMs + " ms");
    }

    @Test
    void unlimitedRateDoesNotBlock() throws Exception {
        RateLimiter limiter = new RateLimiter(0);
        assertTrue(limiter.unlimited());
        long start = System.nanoTime();
        for (int i = 0; i < 1_000; i++) {
            limiter.acquire();
        }
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        assertTrue(elapsedMs < 500L, "unlimited probing must not be throttled");
    }
}
