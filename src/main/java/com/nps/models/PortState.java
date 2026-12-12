package com.nps.models;

import java.util.Locale;

/**
 * Centralized port state model. A state is always interpreted in the context of
 * the scan technique that produced it; see {@link ScanTechnique#classifyExplain}.
 */
public enum PortState {
    OPEN("open", true),
    CLOSED("closed", true),
    FILTERED("filtered", false),
    OPEN_OR_FILTERED("open|filtered", false),
    UNFILTERED("unfiltered", false),
    FILTERED_OR_UNKNOWN("filtered|unknown", false),
    ERROR("error", false),
    SKIPPED("skipped", false),
    NOT_SCANNED("not-scanned", false);

    private final String label;
    private final boolean definitive;

    PortState(String label, boolean definitive) {
        this.label = label;
        this.definitive = definitive;
    }

    public String label() {
        return label;
    }

    /**
     * True when the state is a direct observation that does not require further
     * qualification (an established TCP handshake, or an explicit rejection).
     */
    public boolean definitive() {
        return definitive;
    }

    public boolean isOpenLike() {
        return this == OPEN;
    }

    public boolean isClosedLike() {
        return this == CLOSED;
    }

    public boolean isUncertain() {
        return this == OPEN_OR_FILTERED || this == FILTERED_OR_UNKNOWN || this == UNFILTERED;
    }

    public static PortState parse(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("state is required");
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT).replace('|', '_').replace('-', '_');
        for (PortState state : values()) {
            String candidate = state.name().toLowerCase(Locale.ROOT);
            String label = state.label.toLowerCase(Locale.ROOT).replace('|', '_').replace('-', '_');
            if (candidate.equals(normalized) || label.equals(normalized)
                    || candidate.replace("_", "").equals(normalized.replace("_", ""))) {
                return state;
            }
        }
        if (normalized.equals("open_filtered")) {
            return OPEN_OR_FILTERED;
        }
        throw new IllegalArgumentException("unknown port state: " + raw);
    }
}
