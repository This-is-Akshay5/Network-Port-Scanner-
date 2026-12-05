package com.nps.models;

public enum ScanStatus {
    RUNNING("running"),
    COMPLETED("complete"),
    INTERRUPTED("interrupted"),
    CANCELLED("cancelled"),
    FAILED("failed"),
    PARTIAL("partial");

    private final String label;

    ScanStatus(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    public boolean isTerminal() {
        return this != RUNNING;
    }

    public boolean resumable() {
        return this == INTERRUPTED || this == CANCELLED || this == PARTIAL || this == FAILED;
    }

    public static ScanStatus parse(String raw) {
        if (raw == null) {
            return INTERRUPTED;
        }
        for (ScanStatus s : values()) {
            if (s.name().equalsIgnoreCase(raw.trim()) || s.label.equalsIgnoreCase(raw.trim())) {
                return s;
            }
        }
        return INTERRUPTED;
    }
}
