package com.nps.models;

import java.util.List;
import java.util.Objects;

/**
 * A fully resolved scan plan: concrete targets, concrete ports, validated
 * options and the technique that was requested by the user.
 *
 * <p>{@link ScanOptions#technique()} is the technique that actually runs. The
 * requested technique is kept separately so metadata and reports can show an
 * explicit raw-to-connect fallback without mislabelling the results.
 */
public record ScanRequest(List<Target> targets, List<Integer> ports, ScanOptions options,
                          String targetSpec, String portSpec,
                          ScanTechnique requestedTechnique) {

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
        requestedTechnique = requestedTechnique == null ? options.technique() : requestedTechnique;
    }

    /** Backward-compatible constructor: the requested technique is the effective one. */
    public ScanRequest(List<Target> targets, List<Integer> ports, ScanOptions options,
                       String targetSpec, String portSpec) {
        this(targets, ports, options, targetSpec, portSpec, options == null
                ? null : options.technique());
    }

    /** The technique that actually ran. */
    public ScanTechnique technique() {
        return options.technique();
    }

    /** True when the user's technique could not run and an explicit fallback was used. */
    public boolean fallbackApplied() {
        return requestedTechnique != technique();
    }

    public Protocol protocol() {
        return options.technique().protocol();
    }

    public long totalProbes() {
        return (long) targets.size() * ports.size();
    }
}
