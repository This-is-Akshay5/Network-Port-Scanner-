package com.nps.models;

import java.time.Duration;

/** Immutable progress snapshot used by the progress renderer. */
public record ScanProgress(long totalProbes, long completedProbes, long openPorts, long closedPorts,
                           long filteredPorts, long errorPorts, long skippedProbes,
                           Duration elapsed, double currentRate) {

    public long pendingProbes() {
        return Math.max(0, totalProbes - completedProbes - skippedProbes);
    }

    public long uncertainPorts() {
        return Math.max(0, completedProbes - openPorts - closedPorts - errorPorts);
    }

    public int percent() {
        if (totalProbes <= 0) {
            return 0;
        }
        return (int) Math.min(100, Math.round(100.0 * completedProbes / totalProbes));
    }

    public boolean hasReliableEta() {
        return currentRate > 0.5 && pendingProbes() > 0;
    }

    public Duration eta() {
        if (!hasReliableEta()) {
            return Duration.ZERO;
        }
        double seconds = pendingProbes() / currentRate;
        return Duration.ofMillis((long) (seconds * 1000));
    }
}
