package com.nps.models;

import java.util.List;
import java.util.Objects;

/**
 * A fully resolved scan plan: concrete targets, concrete ports and validated options.
 */
public record ScanRequest(List<Target> targets, List<Integer> ports, ScanOptions options,
                          String targetSpec, String portSpec) {

    public ScanRequest {
        Objects.requireNonNull(options, "options");
        targets = List.copyOf(Objects.requireNonNull(targets, "targets"));
        ports = List.copyOf(Objects.requireNonNull(ports, "ports"));
        if (targets.isEmpty()) {
            throw new IllegalArgumentException("scan requires at least one target");
        }
        if (ports.isEmpty()) {
            throw new IllegalArgumentException("scan requires at least one port");
        }
        for (int port : ports) {
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("port out of range: " + port);
            }
        }
        targetSpec = targetSpec == null ? "" : targetSpec;
        portSpec = portSpec == null ? ports.size() + " ports" : portSpec;
    }

    public Protocol protocol() {
        return options.technique().protocol();
    }

    public long totalProbes() {
        return (long) targets.size() * ports.size();
    }
}
