package com.nps.models;

import java.util.Locale;

public enum DiscoveryMode {
    /** ICMP echo where permitted, TCP probes and ARP on the local segment. */
    PING("ping"),
    /** TCP connect probes only. */
    TCP("tcp"),
    /** ARP requests only; limited to the local IPv4 segment. */
    ARP("arp"),
    /** No host discovery (-Pn): scan every supplied target directly. */
    NONE("none");

    private final String id;

    DiscoveryMode(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }

    public static DiscoveryMode parse(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("discovery mode is required");
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "ping", "icmp", "default" -> PING;
            case "tcp" -> TCP;
            case "arp" -> ARP;
            case "none", "no-ping", "pn" -> NONE;
            default -> throw new IllegalArgumentException(
                    "unknown discovery mode: " + raw + " (expected ping, tcp, arp or none)");
        };
    }
}
