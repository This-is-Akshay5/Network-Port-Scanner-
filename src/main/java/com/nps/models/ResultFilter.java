package com.nps.models;

import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable result filter used for terminal output and report export. A filter
 * matches a result only when every configured criterion matches.
 */
public record ResultFilter(Set<PortState> states, boolean openOnly, Protocol protocol,
                           Integer minPort, Integer maxPort, Set<String> services,
                           String hostPattern, Severity minSeverity,
                           Set<ScanTechnique> techniques, AddressFamily family) {

    public ResultFilter {
        states = states == null || states.isEmpty() ? Set.of() : Collections.unmodifiableSet(EnumSet.copyOf(states));
        services = services == null ? Set.of() : services.stream()
                .filter(Objects::nonNull)
                .map(s -> s.trim().toLowerCase(Locale.ROOT))
                .filter(s -> !s.isEmpty())
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
        techniques = techniques == null || techniques.isEmpty() ? Set.of()
                : Collections.unmodifiableSet(EnumSet.copyOf(techniques));
        hostPattern = hostPattern == null || hostPattern.isBlank() ? null : hostPattern.trim();
        if (minPort != null && maxPort != null && minPort > maxPort) {
            throw new IllegalArgumentException("min port must not exceed max port");
        }
    }

    public static ResultFilter all() {
        return new ResultFilter(Set.of(), false, null, null, null, Set.of(), null, null, Set.of(), null);
    }

    public static ResultFilter openPortsOnly() {
        return new ResultFilter(Set.of(PortState.OPEN), true, null, null, null, Set.of(), null, null, Set.of(), null);
    }

    public boolean isNoop() {
        return states.isEmpty() && !openOnly && protocol == null && minPort == null && maxPort == null
                && services.isEmpty() && hostPattern == null && minSeverity == null
                && techniques.isEmpty() && family == null;
    }

    public boolean matches(ScanResult result) {
        if (result == null) {
            return false;
        }
        PortState effective = result.state();
        if (openOnly && effective != PortState.OPEN) {
            return false;
        }
        if (!states.isEmpty() && !states.contains(effective)) {
            return false;
        }
        if (protocol != null && result.protocol() != protocol) {
            return false;
        }
        if (minPort != null && result.port() < minPort) {
            return false;
        }
        if (maxPort != null && result.port() > maxPort) {
            return false;
        }
        if (!techniques.isEmpty() && !techniques.contains(result.technique())) {
            return false;
        }
        if (family != null && result.family() != family) {
            return false;
        }
        if (!services.isEmpty()) {
            String service = result.service() == null ? "unknown" : result.service().name();
            if (result.service() == null || !services.contains(service.toLowerCase(Locale.ROOT))) {
                return false;
            }
        }
        if (hostPattern != null) {
            String pattern = hostPattern.toLowerCase(Locale.ROOT);
            boolean hostMatches = result.target().original().toLowerCase(Locale.ROOT).contains(pattern)
                    || result.target().cleanAddressText().toLowerCase(Locale.ROOT).contains(pattern)
                    || (result.target().hostname() != null
                        && result.target().hostname().toLowerCase(Locale.ROOT).contains(pattern));
            if (!hostMatches) {
                return false;
            }
        }
        return true;
    }

    public boolean matches(Finding finding) {
        if (finding == null) {
            return false;
        }
        if (minSeverity != null && !finding.severity().atLeast(minSeverity)) {
            return false;
        }
        if (protocol != null && protocol != Protocol.TCP && protocol != Protocol.UDP) {
            return false;
        }
        if (minPort != null && finding.port() < minPort) {
            return false;
        }
        if (maxPort != null && finding.port() > maxPort) {
            return false;
        }
        if (!services.isEmpty() && !services.contains(finding.service().toLowerCase(Locale.ROOT))) {
            return false;
        }
        if (family != null && finding.family() != family) {
            return false;
        }
        if (hostPattern != null) {
            String pattern = hostPattern.toLowerCase(Locale.ROOT);
            if (!finding.target().original().toLowerCase(Locale.ROOT).contains(pattern)
                    && !finding.target().cleanAddressText().toLowerCase(Locale.ROOT).contains(pattern)) {
                return false;
            }
        }
        return true;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("states", states.stream().map(Enum::name).toList());
        map.put("openOnly", openOnly);
        map.put("protocol", protocol == null ? null : protocol.id());
        map.put("minPort", minPort);
        map.put("maxPort", maxPort);
        map.put("services", services);
        map.put("host", hostPattern);
        map.put("minSeverity", minSeverity == null ? null : minSeverity.name());
        map.put("techniques", techniques.stream().map(ScanTechnique::id).toList());
        map.put("family", family == null ? null : family.id());
        return map;
    }

    @SuppressWarnings("unchecked")
    public static ResultFilter fromMap(Map<String, Object> map) {
        if (map == null || map.isEmpty()) {
            return all();
        }
        Set<PortState> states = EnumSet.noneOf(PortState.class);
        Object rawStates = map.get("states");
        if (rawStates instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof String value && !value.isBlank()) {
                    try {
                        states.add(PortState.valueOf(value));
                    } catch (IllegalArgumentException ignored) {
                        // Unknown persisted state: keep the filter conservative.
                    }
                }
            }
        }
        Set<ScanTechnique> techniques = EnumSet.noneOf(ScanTechnique.class);
        Object rawTechniques = map.get("techniques");
        if (rawTechniques instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof String value && !value.isBlank()) {
                    try {
                        techniques.add(ScanTechnique.parse(value));
                    } catch (IllegalArgumentException ignored) {
                        // Ignore unknown persisted technique.
                    }
                }
            }
        }
        Set<String> services = Set.of();
        Object rawServices = map.get("services");
        if (rawServices instanceof List<?> list) {
            services = list.stream().filter(java.util.Objects::nonNull)
                    .map(Object::toString).collect(java.util.stream.Collectors.toSet());
        }
        return new ResultFilter(states, Boolean.TRUE.equals(map.get("openOnly")),
                map.get("protocol") instanceof String p ? Protocol.parse(p) : null,
                intOrNull(map.get("minPort")), intOrNull(map.get("maxPort")), services,
                map.get("host") instanceof String h && !h.isBlank() ? h : null,
                map.get("minSeverity") instanceof String s ? Severity.parse(s) : null,
                techniques,
                map.get("family") instanceof String f ? AddressFamily.parse(f) : null);
    }

    private static Integer intOrNull(Object value) {
        if (value instanceof Number number) {
            return number.intValue();
        }
        return value instanceof String text && !text.isBlank()
                ? Integer.parseInt(text.trim()) : null;
    }

    public ResultFilter withOpenOnly(boolean value) {
        return new ResultFilter(states, value, protocol, minPort, maxPort, services, hostPattern,
                minSeverity, techniques, family);
    }

    public ResultFilter withStates(Set<PortState> value) {
        return new ResultFilter(value, openOnly, protocol, minPort, maxPort, services, hostPattern,
                minSeverity, techniques, family);
    }

    public ResultFilter withProtocol(Protocol value) {
        return new ResultFilter(states, openOnly, value, minPort, maxPort, services, hostPattern,
                minSeverity, techniques, family);
    }

    public ResultFilter withPortRange(Integer min, Integer max) {
        return new ResultFilter(states, openOnly, protocol, min, max, services, hostPattern,
                minSeverity, techniques, family);
    }

    public ResultFilter withServices(Set<String> value) {
        return new ResultFilter(states, openOnly, protocol, minPort, maxPort, value, hostPattern,
                minSeverity, techniques, family);
    }

    public ResultFilter withHost(String value) {
        return new ResultFilter(states, openOnly, protocol, minPort, maxPort, services, value,
                minSeverity, techniques, family);
    }

    public ResultFilter withMinSeverity(Severity value) {
        return new ResultFilter(states, openOnly, protocol, minPort, maxPort, services, hostPattern,
                value, techniques, family);
    }

    public ResultFilter withTechniques(Set<ScanTechnique> value) {
        return new ResultFilter(states, openOnly, protocol, minPort, maxPort, services, hostPattern,
                minSeverity, value, family);
    }

    public ResultFilter withFamily(AddressFamily value) {
        return new ResultFilter(states, openOnly, protocol, minPort, maxPort, services, hostPattern,
                minSeverity, techniques, value);
    }
}
