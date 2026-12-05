package com.nps.scanner;

import com.nps.models.ScanStatus;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/** Final, immutable scan statistics. */
public record ScanStats(ScanStatus status, String technique, String protocol, int totalTargets,
                        int scannedTargets, int unresponsiveTargets, long totalProbes,
                        long completedProbes, long openPorts, long closedPorts, long filteredPorts,
                        long errorPorts, long skippedProbes, Instant startedAt, Instant finishedAt,
                        List<String> warnings, String rawCapability, long plannedOperations,
                        long actualOperations, long plannedDiscoveryOperations,
                        long actualDiscoveryOperations) {

    public ScanStats {
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
        rawCapability = rawCapability == null ? "" : rawCapability;
    }

    public Duration duration() {
        if (startedAt == null) {
            return Duration.ZERO;
        }
        return Duration.between(startedAt, finishedAt == null ? Instant.now() : finishedAt);
    }

    public long uncertainPorts() {
        return Math.max(0, completedProbes - openPorts - closedPorts - errorPorts);
    }

    public String durationText() {
        long seconds = Math.max(0, duration().toSeconds());
        if (seconds < 60) {
            return seconds + "s";
        }
        long minutes = seconds / 60;
        return minutes + "m " + (seconds % 60) + "s";
    }
}
