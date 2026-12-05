package com.nps.models;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * A single probe outcome. Immutable and self-describing: every result carries the
 * evidence that produced it and the confidence in that evidence.
 */
public record ScanResult(Target target, int port, Protocol protocol, ScanTechnique technique,
                         PortState state, ServiceInfo service, String evidence,
                         Instant timestamp, long durationMs, Confidence confidence, String error) {

    public ScanResult {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(protocol, "protocol");
        Objects.requireNonNull(technique, "technique");
        Objects.requireNonNull(state, "state");
        service = service == null ? ServiceInfo.UNKNOWN : service;
        evidence = evidence == null ? "" : evidence;
        timestamp = timestamp == null ? Instant.now() : timestamp;
        confidence = confidence == null ? Confidence.NONE : confidence;
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("port out of range: " + port);
        }
    }

    public boolean hasError() {
        return error != null && !error.isBlank();
    }

    public boolean open() {
        return state == PortState.OPEN;
    }

    public AddressFamily family() {
        return target.family();
    }

    public ScanResult withService(ServiceInfo newService, String newEvidence, Confidence newConfidence) {
        return new ScanResult(target, port, protocol, technique, state, newService, newEvidence,
                timestamp, durationMs, newConfidence, error);
    }

    public ScanResult withDuration(Duration duration) {
        return new ScanResult(target, port, protocol, technique, state, service, evidence, timestamp,
                duration.toMillis(), confidence, error);
    }

    public static ScanResult of(Target target, int port, Protocol protocol, ScanTechnique technique,
                                PortState state, String evidence, long durationMs, Confidence confidence) {
        return new ScanResult(target, port, protocol, technique, state, ServiceInfo.UNKNOWN, evidence,
                Instant.now(), durationMs, confidence, null);
    }
}
