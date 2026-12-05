package com.nps.models;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable scan configuration. All values are validated at construction so a
 * malformed option can never reach a scan engine.
 */
public record ScanOptions(ScanTechnique technique, int timeoutMs, int retries, int threads,
                          int rateLimit, boolean serviceDetection, boolean bannerGrab,
                          DiscoveryMode discovery, IpPreference family, int maxTargets,
                          int readTimeoutMs, String interfaceName, boolean verbose,
                          ResultFilter filter) {

    public static final int DEFAULT_TIMEOUT_MS = 1000;
    public static final int DEFAULT_READ_TIMEOUT_MS = 2000;
    public static final int DEFAULT_THREADS = 100;
    public static final int MAX_THREADS = 1024;
    public static final int DEFAULT_RATE = 500;
    public static final int DEFAULT_RETRIES = 1;
    public static final int DEFAULT_MAX_TARGETS = 256;

    public ScanOptions {
        Objects.requireNonNull(technique, "technique");
        Objects.requireNonNull(discovery, "discovery");
        Objects.requireNonNull(family, "family");
        filter = filter == null ? ResultFilter.all() : filter;
        if (timeoutMs < 50 || timeoutMs > 600_000) {
            throw new IllegalArgumentException("timeout must be between 50 and 600000 ms");
        }
        if (readTimeoutMs < 50 || readTimeoutMs > 600_000) {
            throw new IllegalArgumentException("read timeout must be between 50 and 600000 ms");
        }
        if (retries < 0 || retries > 10) {
            throw new IllegalArgumentException("retries must be between 0 and 10");
        }
        if (threads < 1 || threads > MAX_THREADS) {
            throw new IllegalArgumentException("threads must be between 1 and " + MAX_THREADS);
        }
        if (rateLimit < 0) {
            throw new IllegalArgumentException("rate must be zero (unlimited) or a positive probe count per second");
        }
        if (maxTargets < 1 || maxTargets > 1_000_000) {
            throw new IllegalArgumentException("max targets must be between 1 and 1000000");
        }
        if (serviceDetection && !technique.supportsServiceDetection()) {
            throw new IllegalArgumentException("service detection is not available for " + technique.id());
        }
        if (bannerGrab && !technique.supportsServiceDetection()) {
            throw new IllegalArgumentException("banner grabbing is not available for " + technique.id());
        }
        if (interfaceName != null && interfaceName.isBlank()) {
            interfaceName = null;
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public static ScanOptions defaults() {
        return builder().build();
    }

    public int effectiveReadTimeoutMs() {
        return Math.max(readTimeoutMs, timeoutMs);
    }

    /** Stable field names used by configuration persistence and reports. */
    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("scanType", technique.id());
        map.put("protocol", technique.protocol().id());
        map.put("timeoutMs", timeoutMs);
        map.put("readTimeoutMs", readTimeoutMs);
        map.put("retries", retries);
        map.put("threads", threads);
        map.put("rate", rateLimit);
        map.put("serviceDetection", serviceDetection);
        map.put("bannerGrab", bannerGrab);
        map.put("discovery", discovery.id());
        map.put("addressFamily", family.id());
        map.put("maxTargets", maxTargets);
        map.put("interface", interfaceName);
        map.put("verbose", verbose);
        map.put("filter", filter.toMap());
        return map;
    }

    /** Rebuilds options from persisted configuration. Unknown keys use defaults. */
    public static ScanOptions fromMap(Map<String, Object> map) {
        Builder builder = builder();
        if (map == null) {
            return builder.build();
        }
        Object scanType = map.get("scanType");
        if (scanType instanceof String value && !value.isBlank()) {
            builder.scanType(value);
        }
        builder.timeoutMs(intValue(map.get("timeoutMs"), DEFAULT_TIMEOUT_MS));
        builder.readTimeoutMs(intValue(map.get("readTimeoutMs"), DEFAULT_READ_TIMEOUT_MS));
        builder.retries(intValue(map.get("retries"), DEFAULT_RETRIES));
        builder.threads(intValue(map.get("threads"), DEFAULT_THREADS));
        builder.rateLimit(intValue(map.get("rate"), DEFAULT_RATE));
        builder.serviceDetection(boolValue(map.get("serviceDetection")));
        builder.bannerGrab(boolValue(map.get("bannerGrab")));
        Object discovery = map.get("discovery");
        if (discovery instanceof String value && !value.isBlank()) {
            builder.discovery(DiscoveryMode.parse(value));
        }
        Object family = map.get("addressFamily");
        if (family instanceof String value && !value.isBlank()) {
            builder.family(switch (value) {
                case "ipv4" -> IpPreference.IPV4;
                case "ipv6" -> IpPreference.IPV6;
                default -> IpPreference.AUTO;
            });
        }
        builder.maxTargets(intValue(map.get("maxTargets"), DEFAULT_MAX_TARGETS));
        Object iface = map.get("interface");
        if (iface instanceof String value && !value.isBlank()) {
            builder.interfaceName(value);
        }
        builder.verbose(boolValue(map.get("verbose")));
        Object filter = map.get("filter");
        if (filter instanceof Map<?, ?> filterMap) {
            @SuppressWarnings("unchecked")
            Map<String, Object> typed = (Map<String, Object>) filterMap;
            builder.filter(ResultFilter.fromMap(typed));
        }
        return builder.build();
    }

    private static int intValue(Object value, int fallback) {
        if (value instanceof Number number) {
            return number.intValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Integer.parseInt(text.trim());
            } catch (NumberFormatException ignored) {
                return fallback;
            }
        }
        return fallback;
    }

    private static boolean boolValue(Object value) {
        if (value instanceof Boolean bool) {
            return bool;
        }
        return value instanceof String text && Boolean.parseBoolean(text.trim());
    }

    public static final class Builder {
        private ScanTechnique technique = ScanTechnique.TCP_CONNECT;
        private int timeoutMs = DEFAULT_TIMEOUT_MS;
        private int readTimeoutMs = DEFAULT_READ_TIMEOUT_MS;
        private int retries = DEFAULT_RETRIES;
        private int threads = DEFAULT_THREADS;
        private int rateLimit = DEFAULT_RATE;
        private boolean serviceDetection;
        private boolean bannerGrab;
        private DiscoveryMode discovery = DiscoveryMode.PING;
        private IpPreference family = IpPreference.AUTO;
        private int maxTargets = DEFAULT_MAX_TARGETS;
        private String interfaceName;
        private boolean verbose;
        private ResultFilter filter = ResultFilter.all();

        public Builder technique(ScanTechnique value) {
            this.technique = value;
            return this;
        }

        public Builder scanType(String value) {
            this.technique = ScanTechnique.parse(value);
            return this;
        }

        public Builder timeoutMs(int value) {
            this.timeoutMs = value;
            return this;
        }

        public Builder readTimeoutMs(int value) {
            this.readTimeoutMs = value;
            return this;
        }

        public Builder retries(int value) {
            this.retries = value;
            return this;
        }

        public Builder threads(int value) {
            this.threads = value;
            return this;
        }

        public Builder rateLimit(int value) {
            this.rateLimit = value;
            return this;
        }

        public Builder serviceDetection(boolean value) {
            this.serviceDetection = value;
            return this;
        }

        public Builder bannerGrab(boolean value) {
            this.bannerGrab = value;
            return this;
        }

        public Builder discovery(DiscoveryMode value) {
            this.discovery = value;
            return this;
        }

        public Builder family(IpPreference value) {
            this.family = value;
            return this;
        }

        public Builder maxTargets(int value) {
            this.maxTargets = value;
            return this;
        }

        public Builder interfaceName(String value) {
            this.interfaceName = value;
            return this;
        }

        public Builder verbose(boolean value) {
            this.verbose = value;
            return this;
        }

        public Builder filter(ResultFilter value) {
            this.filter = value;
            return this;
        }

        public ScanOptions build() {
            return new ScanOptions(technique, timeoutMs, retries, threads, rateLimit,
                    serviceDetection, bannerGrab, discovery, family, maxTargets, readTimeoutMs,
                    interfaceName, verbose, filter);
        }
    }
}
