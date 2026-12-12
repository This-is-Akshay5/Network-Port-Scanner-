package com.nps.models;

import java.util.Locale;

public enum Protocol {
    TCP("tcp"),
    UDP("udp");

    private final String id;

    Protocol(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }

    public static Protocol parse(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("protocol is required");
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "tcp" -> TCP;
            case "udp" -> UDP;
            case "both" -> throw new IllegalArgumentException(
                    "protocol 'both' must be handled by scanning TCP and UDP separately");
            default -> throw new IllegalArgumentException("unknown protocol: " + raw + " (expected tcp or udp)");
        };
    }
}
