package com.nps.models;

import java.time.Instant;
import java.util.Objects;

/** Persisted scan metadata as shown in `nps history`. */
public record ScanRecord(long id, Instant startedAt, Instant finishedAt, ScanStatus status,
                         String technique, String protocol, String targetSpec, String portSpec,
                         int totalTargets, int totalPorts, long openPorts, long closedPorts,
                         long filteredPorts, long errorPorts, String optionsJson) {

    public ScanRecord {
        Objects.requireNonNull(status, "status");
        technique = technique == null ? "tcp-connect" : technique;
        protocol = protocol == null ? "tcp" : protocol;
        targetSpec = targetSpec == null ? "" : targetSpec;
        portSpec = portSpec == null ? "" : portSpec;
        optionsJson = optionsJson == null ? "{}" : optionsJson;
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
