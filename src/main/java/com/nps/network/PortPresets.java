package com.nps.network;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Loads port presets and the port/service reference table from packaged
 * resources. Both are read-only and never fetched from the network.
 */
public final class PortPresets {

    public static final List<String> PRESET_NAMES = List.of("common", "top100", "top1000", "full");

    private static final Map<String, List<Integer>> PRESET_CACHE = new LinkedHashMap<>();
    private static final Map<String, String> SERVICE_NAMES;

    static {
        SERVICE_NAMES = loadServices();
    }

    private PortPresets() {
    }

    public static List<Integer> preset(String name) {
        String key = name == null ? "" : name.trim().toLowerCase(Locale.ROOT);
        if (key.equals("full") || key.equals("all")) {
            List<Integer> all = new ArrayList<>(65535);
            for (int port = 1; port <= 65535; port++) {
                all.add(port);
            }
            return Collections.unmodifiableList(all);
        }
        List<Integer> cached;
        synchronized (PRESET_CACHE) {
            cached = PRESET_CACHE.get(key);
        }
        if (cached != null) {
            return cached;
        }
        String resource = "/ports/" + key + ".txt";
        List<Integer> ports = new ArrayList<>();
        try (InputStream in = PortPresets.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalArgumentException("unknown port preset: " + name
                        + " (available: " + String.join(", ", PRESET_NAMES) + ")");
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                        continue;
                    }
                    try {
                        int port = Integer.parseInt(trimmed);
                        if (port >= 1 && port <= 65535) {
                            ports.add(port);
                        }
                    } catch (NumberFormatException ignored) {
                        // Resource corruption is handled by the caller-visible empty result below.
                    }
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException("cannot read port preset " + name, e);
        }
        if (ports.isEmpty()) {
            throw new IllegalStateException("port preset " + name + " contained no valid ports");
        }
        List<Integer> immutable = List.copyOf(ports);
        synchronized (PRESET_CACHE) {
            PRESET_CACHE.put(key, immutable);
        }
        return immutable;
    }

    public static boolean isPreset(String token) {
        if (token == null) {
            return false;
        }
        String key = token.trim().toLowerCase(Locale.ROOT);
        return key.equals("full") || key.equals("all") || key.equals("common")
                || key.equals("top100") || key.equals("top1000");
    }

    /** Port-based default label, used only when no protocol evidence is available. */
    public static Optional<String> serviceName(int port, String protocol) {
        // Labels never cross protocols: a UDP port is not labelled from its TCP
        // assignment, because that would invent evidence.
        return Optional.ofNullable(SERVICE_NAMES.get(port + "/" + protocol));
    }

    public static Map<String, String> services() {
        return SERVICE_NAMES;
    }

    private static Map<String, String> loadServices() {
        Map<String, String> map = new LinkedHashMap<>();
        try (InputStream in = PortPresets.class.getResourceAsStream("/ports/services.tsv")) {
            if (in == null) {
                return Map.of();
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                        continue;
                    }
                    String[] parts = trimmed.split("\t");
                    if (parts.length < 3) {
                        continue;
                    }
                    try {
                        int port = Integer.parseInt(parts[0].trim());
                        String protocol = parts[1].trim().toLowerCase(Locale.ROOT);
                        String name = parts[2].trim();
                        if (port >= 1 && port <= 65535 && !name.isEmpty()) {
                            map.put(port + "/" + protocol, name);
                        }
                    } catch (NumberFormatException ignored) {
                        // Skip malformed rows; the table is a convenience, not scan data.
                    }
                }
            }
        } catch (IOException e) {
            return Map.of();
        }
        return Collections.unmodifiableMap(map);
    }
}
