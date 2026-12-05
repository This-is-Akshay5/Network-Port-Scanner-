package com.nps.cli;

import com.nps.models.ScanProgress;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProgressRenderTest {

    private static ScanProgress progress(long total, long done, long open, long closed,
                                         long filtered, Duration elapsed, double rate) {
        return new ScanProgress(total, done, open, closed, filtered, 0, 0, elapsed, rate);
    }

    private static String render(ScanProgress value) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8);
        TerminalListener listener = new TerminalListener(1, new Ansi(false), out, null, true, false);
        listener.onProgress(value);
        return bytes.toString(StandardCharsets.UTF_8);
    }

    @Test
    void progressLineShowsElapsedTimeRatioAndStates() {
        String line = render(progress(300, 150, 3, 7, 2, Duration.ofSeconds(12), 12.5));
        assertTrue(line.contains("50%"), line);
        assertTrue(line.contains("150/300"), line);
        assertTrue(line.contains("elapsed 12s"), line);
        assertTrue(line.contains("open 3"), line);
        assertTrue(line.contains("closed 7"), line);
        assertTrue(line.contains("filt 2"), line);
        assertTrue(line.contains("12/s") || line.contains("13/s"), line);
    }

    @Test
    void unreliableRateHidesTheEtaInsteadOfInventingOne() {
        String line = render(progress(100, 10, 0, 0, 0, Duration.ofSeconds(3), 0.1));
        assertTrue(line.contains("eta --"), line);
    }

    @Test
    void progressNeverEmitsColorWhenDisabled() {
        String line = render(progress(10, 5, 1, 4, 0, Duration.ofSeconds(2), 2));
        assertFalse(line.contains("\u001B["), line);
    }

    @Test
    void degenerateSnapshotsRenderWithoutThrowing() {
        String line = render(progress(0, 0, 0, 0, 0, Duration.ZERO, 0));
        assertNotNull(line);
        assertTrue(line.contains("0%"), line);
        assertTrue(line.contains("elapsed 0s"), line);
    }
}
