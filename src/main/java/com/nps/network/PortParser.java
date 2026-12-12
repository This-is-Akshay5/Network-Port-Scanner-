package com.nps.network;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;

/**
 * Parses port specifications: single ports, comma separated lists, ranges,
 * presets (common, top100, top1000, full) and whitespace separated combinations.
 * Results are deduplicated and sorted ascending.
 */
public final class PortParser {

    private PortParser() {
    }

    public static List<Integer> parse(String spec) {
        if (spec == null || spec.isBlank()) {
            throw new IllegalArgumentException("port specification is empty");
        }
        TreeSet<Integer> ports = new TreeSet<>();
        for (String token : spec.split("[,\\s]+")) {
            String value = token.trim();
            if (value.isEmpty()) {
                continue;
            }
            if (PortPresets.isPreset(value)) {
                ports.addAll(PortPresets.preset(value));
                continue;
            }
            if (value.indexOf('-') > 0) {
                int dash = value.indexOf('-');
                String fromText = value.substring(0, dash).trim();
                String toText = value.substring(dash + 1).trim();
                int from = parsePort(fromText, value);
                int to = parsePort(toText, value);
                if (from > to) {
                    throw new IllegalArgumentException("invalid port range (start exceeds end): " + value);
                }
                if (to - from > 65535) {
                    throw new IllegalArgumentException("port range too large: " + value);
                }
                for (int port = from; port <= to; port++) {
                    ports.add(port);
                }
                continue;
            }
            ports.add(parsePort(value, value));
        }
        if (ports.isEmpty()) {
            throw new IllegalArgumentException("no valid ports in specification: " + spec);
        }
        return List.copyOf(new ArrayList<>(ports));
    }

    public static int parsePort(String text, String context) {
        if (text == null || text.isEmpty()) {
            throw new IllegalArgumentException("empty port value in: " + context);
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            // ASCII digits only: Character.isDigit and Integer.parseInt also
            // accept non-ASCII digits, which must not reach a port number.
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("invalid port '" + text + "' in: " + context);
            }
        }
        final int port;
        try {
            port = Integer.parseInt(text);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("invalid port '" + text + "' in: " + context);
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("port out of range (1-65535): " + port);
        }
        return port;
    }

    public static int parsePortOrZero(String text) {
        if (text == null || text.isBlank()) {
            return 0;
        }
        return parsePort(text.trim(), text);
    }

    /** Renders a compact, human readable form of a port list. */
    public static String describe(List<Integer> ports) {
        if (ports.isEmpty()) {
            return "none";
        }
        if (ports.size() == 65535) {
            return "1-65535 (full)";
        }
        StringBuilder sb = new StringBuilder();
        int count = 0;
        int rangeStart = ports.get(0);
        int previous = rangeStart;
        List<String> pieces = new ArrayList<>();
        for (int i = 1; i < ports.size(); i++) {
            int port = ports.get(i);
            if (port == previous + 1) {
                previous = port;
                continue;
            }
            pieces.add(rangeStart == previous ? Integer.toString(rangeStart) : rangeStart + "-" + previous);
            if (++count >= 12) {
                pieces.add("...");
                return String.join(",", pieces);
            }
            rangeStart = port;
            previous = port;
        }
        pieces.add(rangeStart == previous ? Integer.toString(rangeStart) : rangeStart + "-" + previous);
        if (pieces.size() > 12) {
            return String.join(",", pieces.subList(0, 12)) + ",...";
        }
        return String.join(",", pieces);
    }

    public static String normalizePresetName(String raw) {
        return raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
    }
}
