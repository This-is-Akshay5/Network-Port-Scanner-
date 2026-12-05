package com.nps.models;

import java.util.Locale;

/**
 * Scanning techniques. Raw techniques require a packet-level backend
 * (libpcap/Npcap through Pcap4J) and are never silently downgraded to TCP connect.
 */
public enum ScanTechnique {
    TCP_CONNECT("tcp-connect", "TCP Connect", Protocol.TCP, false, true),
    TCP_SYN("syn", "TCP SYN", Protocol.TCP, true, true),
    UDP("udp", "UDP", Protocol.UDP, false, true),
    TCP_ACK("ack", "TCP ACK", Protocol.TCP, true, false),
    TCP_FIN("fin", "TCP FIN", Protocol.TCP, true, false),
    TCP_NULL("null", "TCP NULL", Protocol.TCP, true, false),
    TCP_XMAS("xmas", "TCP XMAS", Protocol.TCP, true, false);

    private final String id;
    private final String displayName;
    private final Protocol protocol;
    private final boolean requiresRawBackend;
    private final boolean supportsServiceDetection;

    ScanTechnique(String id, String displayName, Protocol protocol, boolean requiresRawBackend,
                  boolean supportsServiceDetection) {
        this.id = id;
        this.displayName = displayName;
        this.protocol = protocol;
        this.requiresRawBackend = requiresRawBackend;
        this.supportsServiceDetection = supportsServiceDetection;
    }

    public String id() {
        return id;
    }

    public String displayName() {
        return displayName;
    }

    public Protocol protocol() {
        return protocol;
    }

    public boolean requiresRawBackend() {
        return requiresRawBackend;
    }

    public boolean supportsServiceDetection() {
        return supportsServiceDetection;
    }

    /** True for FIN/NULL/XMAS, which can never prove a service is listening. */
    public boolean isInconclusiveByDesign() {
        return this == TCP_FIN || this == TCP_NULL || this == TCP_XMAS;
    }

    /**
     * Whether two techniques produce interchangeable OPEN/CLOSED conclusions.
     *
     * <p>Documented matrix:
     * <ul>
     *   <li>{@code tcp-connect} and {@code syn} — DIRECT: both require a completed
     *       handshake or SYN/ACK for OPEN and an explicit rejection for CLOSED.</li>
     *   <li>the same technique — DIRECT: identical observations are comparable.</li>
     *   <li>anything involving {@code ack}, {@code fin}, {@code null} or
     *       {@code xmas} — NONE: these techniques cannot prove a listener, so their
     *       states (including equal ones) are never treated as interchangeable.</li>
     *   <li>{@code udp} is only ever compared with {@code udp}.</li>
     * </ul>
     */
    public ComparisonMode comparisonMode(ScanTechnique other) {
        if (other == null) {
            return ComparisonMode.NONE;
        }
        if (this == other) {
            return ComparisonMode.DIRECT;
        }
        boolean bothHandshake = (this == TCP_CONNECT || this == TCP_SYN)
                && (other == TCP_CONNECT || other == TCP_SYN);
        return bothHandshake ? ComparisonMode.DIRECT : ComparisonMode.NONE;
    }

    /** Port-state comparability between two techniques. */
    public enum ComparisonMode {
        /** OPEN and CLOSED are exchangeable observations. */
        DIRECT,
        /** States from the two techniques are not exchangeable. */
        NONE
    }

    public static ScanTechnique parse(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("scan type is required");
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT).replace('_', '-');
        return switch (normalized) {
            case "tcp-connect", "connect", "tcp", "syn-connect" -> TCP_CONNECT;
            case "syn", "tcp-syn", "half-open" -> TCP_SYN;
            case "udp" -> UDP;
            case "ack", "tcp-ack" -> TCP_ACK;
            case "fin", "tcp-fin" -> TCP_FIN;
            case "null", "tcp-null" -> TCP_NULL;
            case "xmas", "tcp-xmas" -> TCP_XMAS;
            default -> throw new IllegalArgumentException("unknown scan type: " + raw
                    + " (expected tcp-connect, syn, udp, ack, fin, null or xmas)");
        };
    }

    /** Human-readable interpretation rules for this technique, used in output and docs. */
    public String classifyExplain() {
        return switch (this) {
            case TCP_CONNECT -> "connect() success = open; connection refused = closed; timeout = filtered or host unreachable";
            case TCP_SYN -> "SYN/ACK = open; RST = closed; ICMP unreachable = filtered; no response = filtered";
            case TCP_ACK -> "RST = unfiltered; ICMP unreachable = filtered; no response = filtered. ACK never proves a listener";
            case TCP_FIN, TCP_NULL, TCP_XMAS ->
                    "RST = closed; no response = open|filtered (inconclusive by design, never proof of a listener)";
            case UDP -> "a datagram from the target port = open (a responder answered); ICMP port unreachable = closed; other ICMP = filtered; no response = open|filtered (silence is never proof of a closed port)";
        };
    }
}
