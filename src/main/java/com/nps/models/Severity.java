package com.nps.models;

public enum Severity {
    CRITICAL(4),
    HIGH(3),
    MEDIUM(2),
    LOW(1),
    INFO(0);

    private final int weight;

    Severity(int weight) {
        this.weight = weight;
    }

    public int weight() {
        return weight;
    }

    public boolean atLeast(Severity other) {
        return this.weight >= other.weight;
    }

    public static Severity parse(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("severity is required");
        }
        for (Severity s : values()) {
            if (s.name().equalsIgnoreCase(raw.trim())) {
                return s;
            }
        }
        throw new IllegalArgumentException("unknown severity: " + raw + " (expected critical, high, medium, low or info)");
    }
}
