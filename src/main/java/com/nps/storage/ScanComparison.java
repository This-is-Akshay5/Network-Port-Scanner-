package com.nps.storage;

import java.util.List;

/**
 * Coverage-aware diff between two stored scans, ordered for deterministic reporting.
 *
 * <p>A port that one scan did not examine is never reported as CLOSED. It is
 * reported as {@code newly observed} or {@code no longer observed}, with the
 * state the other scan actually saw. Incompatible configurations and partial
 * scans are recorded in {@code notComparable} and {@code errors}.
 */
public record ScanComparison(long firstId, long secondId,
                             List<String> newlyOpen,
                             List<String> noLongerOpen,
                             List<String> stateChanges,
                             List<String> newlyObserved,
                             List<String> noLongerObserved,
                             List<String> notComparable,
                             List<String> configurationNotes,
                             List<String> errors) {

    public ScanComparison {
        newlyOpen = List.copyOf(newlyOpen);
        noLongerOpen = List.copyOf(noLongerOpen);
        stateChanges = List.copyOf(stateChanges);
        newlyObserved = List.copyOf(newlyObserved);
        noLongerObserved = List.copyOf(noLongerObserved);
        notComparable = List.copyOf(notComparable);
        configurationNotes = List.copyOf(configurationNotes);
        errors = List.copyOf(errors);
    }

    /**
     * True only when both scans examined the same ports with the same result and
     * no comparison error occurred. A comparison error can never be identical.
     */
    public boolean identical() {
        return newlyOpen.isEmpty() && noLongerOpen.isEmpty() && stateChanges.isEmpty()
                && newlyObserved.isEmpty() && noLongerObserved.isEmpty()
                && notComparable.isEmpty() && configurationNotes.isEmpty() && errors.isEmpty();
    }

    public int changes() {
        return newlyOpen.size() + noLongerOpen.size() + stateChanges.size()
                + newlyObserved.size() + noLongerObserved.size();
    }

    public String summary() {
        StringBuilder sb = new StringBuilder();
        if (identical()) {
            sb.append("scan ").append(firstId).append(" and ").append(secondId)
                    .append(" have identical, fully comparable port states");
        } else {
            sb.append(newlyOpen.size()).append(" newly open, ")
                    .append(noLongerOpen.size()).append(" no longer open, ")
                    .append(stateChanges.size()).append(" state changes, ")
                    .append(newlyObserved.size()).append(" newly observed, ")
                    .append(noLongerObserved.size()).append(" no longer observed, ")
                    .append(notComparable.size()).append(" not comparable, ")
                    .append(configurationNotes.size()).append(" configuration notes, ")
                    .append(errors.size()).append(" comparison errors");
        }
        return sb.toString();
    }
}