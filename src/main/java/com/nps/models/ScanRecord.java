package com.nps.models;

import java.time.Instant;
import java.util.Objects;

/**
 * Persisted scan metadata as shown in `nps history`.
 *
 * <p>{@code technique} is the technique that actually ran and {@code
 * requestedTechnique} is the one that was requested; they differ only for an
 * explicit raw-to-connect fallback.
 */
public record ScanRecord(long id, Instant startedAt, Instant finishedAt, ScanStatus status,
                         String technique, String protocol, String targetSpec, String portSpec,
                         int totalTargets, int totalPorts, long openPorts, long closedPorts,
                         long filteredPorts, long errorPorts, String optionsJson,
                         String requestedTechnique) {

    public ScanRecord {
        Objects.requireNonNull(status, "status");
        technique = technique == null ? "tcp-connect" : technique;
        protocol = protocol == null ? "tcp" : protocol;
        targetSpec = targetSpec == null ? "" : targetSpec;
        portSpec = portSpec == null ? "" : portSpec;
        optionsJson = optionsJson == null ? "{}" : optionsJson;
        requestedTechnique = requestedTechnique == null || requestedTechnique.isBlank()
                ? technique : requestedTechnique;
    }

    /** Backward-compatible constructor for a scan that ran its requested technique. */
    public ScanRecord(long id, Instant startedAt, Instant finishedAt, ScanStatus status,
                      String technique, String protocol, String targetSpec, String portSpec,
                      int totalTargets, int totalPorts, long openPorts, long closedPorts,
                      long filteredPorts, long errorPorts, String optionsJson) {
        this(id, startedAt, finishedAt, status, technique, protocol, targetSpec, portSpec,
                totalTargets, totalPorts, openPorts, closedPorts, filteredPorts, errorPorts,
                optionsJson, technique);
    }

    /** True when an explicit fallback replaced the requested technique. */
    public boolean fallbackApplied() {
        return technique != null && !requestedTechnique.equals(technique);
    }

    /** Requested technique for reports, marking an explicit fallback. */
    public String techniqueText() {
        return fallbackApplied()
                ? requestedTechnique + " -> " + technique + " (fallback)"
                : technique;
    }

    public String durationText() {
        if (startedAt == null) {
            return "-";
        }
        Instant end = finishedAt != null ? finishedAt : Instant.now();
        long seconds = Math.max(0, java.time.Duration.between(startedAt, end).toSeconds());
        if (seconds < 60) {
            return seconds + "s";
        }
        return (seconds / 60) + "m" + (seconds % 60) + "s";
    }
}
