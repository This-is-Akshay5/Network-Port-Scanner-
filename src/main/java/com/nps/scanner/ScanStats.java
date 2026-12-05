package com.nps.scanner;

import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * Final, immutable scan statistics.
 *
 * <p>{@code technique} is the technique that actually ran and {@code
 * requestedTechnique} is the one the user asked for. They differ only when an
 * explicit raw-to-connect fallback was applied.
 */
public record ScanStats(ScanStatus status, String technique, String protocol, int totalTargets,
                        int scannedTargets, int unresponsiveTargets, long totalProbes,
                        long completedProbes, long openPorts, long closedPorts, long filteredPorts,
                        long errorPorts, long skippedProbes, Instant startedAt, Instant finishedAt,
                        List<String> warnings, String rawCapability, long plannedOperations,
                        long actualOperations, long plannedDiscoveryOperations,
                        long actualDiscoveryOperations, String requestedTechnique) {

    public ScanStats {
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
        rawCapability = rawCapability == null ? "" : rawCapability;
        requestedTechnique = requestedTechnique == null || requestedTechnique.isBlank()
                ? technique : requestedTechnique;
    }

    /** True when an explicit fallback replaced the requested technique. */
    public boolean fallbackApplied() {
        return requestedTechnique != null && technique != null
                && !requestedTechnique.equals(technique);
    }

    /** Requested technique for display, marking an explicit fallback. */
    public String techniqueText() {
        ScanTechnique.parse(technique);
        return fallbackApplied()
                ? requestedTechnique + " -> " + technique + " (fallback)"
                : technique;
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
