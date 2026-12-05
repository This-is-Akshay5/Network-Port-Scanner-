package com.nps.scanner.raw;

import com.nps.exceptions.CapabilityException;
import com.nps.models.ScanTechnique;

import java.util.Locale;

/**
 * Decides what happens when a raw scan technique is requested but the packet
 * backend is unusable.
 *
 * <p>Nothing is ever downgraded silently. Without an explicit option the scan
 * fails with the missing prerequisite. With {@code --fallback tcp-connect} the
 * scan continues with TCP connect, and the requested and actual techniques are
 * kept separately so a report can never present connect results as SYN scans.
 */
public final class RawFallback {

    /** The only supported fallback mode. */
    public static final String TCP_CONNECT = "tcp-connect";

    private RawFallback() {
    }

    /** Outcome of resolving a requested technique against the backend. */
    public record Resolution(ScanTechnique requested, ScanTechnique effective, boolean applied,
                             String reason) {

        public Resolution {
            reason = reason == null ? "" : reason;
        }

        public boolean fallbackApplied() {
            return applied;
        }
    }

    /**
     * Resolves the effective technique.
     *
     * @param requested the technique the user asked for
     * @param status    backend probe result, or {@code null} when the technique
     *                  does not need the raw backend
     * @param option    raw value of {@code --fallback}, or {@code null}
     * @throws IllegalArgumentException for an unsupported fallback value
     * @throws CapabilityException      when the backend is unusable and no
     *                                  fallback was explicitly requested
     */
    public static Resolution resolve(ScanTechnique requested, RawBackendStatus status,
                                     String option) {
        if (requested == null) {
            throw new IllegalArgumentException("requested technique is required");
        }
        String fallback = normalize(option);
        if (fallback != null && !fallback.equals(TCP_CONNECT)) {
            throw new IllegalArgumentException("--fallback only accepts " + TCP_CONNECT
                    + " (got " + option + ")");
        }
        if (!requested.requiresRawBackend()) {
            return new Resolution(requested, requested, false, "");
        }
        if (status != null && status.available()) {
            return new Resolution(requested, requested, false, "");
        }
        if (fallback == null) {
            String detail = status == null ? "raw backend was not probed" : status.detail();
            throw new CapabilityException("raw scanning (" + requested.id()
                    + ") is unavailable: " + detail,
                    status == null ? "" : status.prerequisite());
        }
        String detail = status == null ? "" : status.detail();
        String reason = "requested " + requested.displayName() + " scans need libpcap/Npcap and"
                + " capture privileges"
                + (detail.isBlank() ? "" : " (" + detail + ")")
                + "; continuing with " + TCP_CONNECT + " because --fallback " + TCP_CONNECT
                + " was given. Results are recorded as " + TCP_CONNECT
                + " scans, never as " + requested.id() + " scans";
        return new Resolution(requested, ScanTechnique.TCP_CONNECT, true, reason);
    }

    private static String normalize(String option) {
        if (option == null || option.isBlank()) {
            return null;
        }
        return option.trim().toLowerCase(Locale.ROOT).replace('_', '-');
    }
}
