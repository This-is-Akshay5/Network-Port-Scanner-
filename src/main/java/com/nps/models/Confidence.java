package com.nps.models;

public enum Confidence {
    HIGH(3, "high"),
    MEDIUM(2, "medium"),
    LOW(1, "low"),
    NONE(0, "none");

    private final int weight;
    private final String label;

    Confidence(int weight, String label) {
        this.weight = weight;
        this.label = label;
    }

    public int weight() {
        return weight;
    }

    public String label() {
        return label;
    }

    public static Confidence lowest(Confidence a, Confidence b) {
        return a.weight <= b.weight ? a : b;
    }

    public static Confidence parse(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("confidence is required");
        }
        for (Confidence c : values()) {
            if (c.name().equalsIgnoreCase(raw.trim()) || c.label.equalsIgnoreCase(raw.trim())) {
                return c;
            }
        }
        throw new IllegalArgumentException("unknown confidence: " + raw);
    }
}
