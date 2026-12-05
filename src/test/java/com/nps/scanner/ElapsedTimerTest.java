package com.nps.scanner;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ElapsedTimerTest {

    @Test
    void elapsedIsDerivedFromTheMonotonicSource() {
        AtomicLong clock = new AtomicLong(1_000_000L);
        ElapsedTimer timer = new ElapsedTimer(clock::get);
        clock.set(1_250_000_000L);
        assertEquals(Duration.ofSeconds(1).plusMillis(249), timer.elapsed());
    }

    @Test
    void aBackwardsClockNeverProducesNegativeElapsedTime() {
        AtomicLong clock = new AtomicLong(5_000_000_000L);
        ElapsedTimer timer = new ElapsedTimer(clock::get);
        clock.set(1_000L);
        assertEquals(Duration.ZERO, timer.elapsed());
    }

    @Test
    void elapsedGrowsMonotonicallyAcrossReads() {
        AtomicLong clock = new AtomicLong(0L);
        ElapsedTimer timer = new ElapsedTimer(clock::get);
        Duration first = timer.elapsed();
        clock.addAndGet(2_000_000_000L);
        Duration second = timer.elapsed();
        clock.addAndGet(1_000_000_000L);
        Duration third = timer.elapsed();
        assertEquals(Duration.ofSeconds(2), second);
        assertEquals(Duration.ofSeconds(3), third);
        assertEquals(Duration.ZERO, first);
    }
}
