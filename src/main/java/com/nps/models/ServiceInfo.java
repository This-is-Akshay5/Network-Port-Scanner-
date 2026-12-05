package com.nps.models;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Evidence-based service identification. Missing evidence means UNKNOWN, never a
 * guessed version string.
 */
public record ServiceInfo(String name, String product, String version, String banner,
                          Confidence confidence, Map<String, String> details) {

    public static final ServiceInfo UNKNOWN =
            new ServiceInfo("unknown", null, null, null, Confidence.NONE, Map.of());

    public ServiceInfo {
        name = name == null || name.isBlank() ? "unknown" : name.trim();
        details = details == null ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(details));
        confidence = confidence == null ? Confidence.NONE : confidence;
    }

    public static ServiceInfo named(String name, Confidence confidence, String evidence) {
        return new ServiceInfo(name, null, null, evidence, confidence, Map.of());
    }

    public static ServiceInfo versioned(String name, String product, String version, String banner,
                                        Confidence confidence) {
        return new ServiceInfo(name, product, version, banner, confidence, Map.of());
    }

    public boolean known() {
        return !"unknown".equalsIgnoreCase(name) && confidence != Confidence.NONE;
    }

    public String describe() {
        StringBuilder sb = new StringBuilder(name);
        if (product != null && !product.isBlank() && !product.equalsIgnoreCase(name)) {
            sb.append(' ').append(product);
        }
        if (version != null && !version.isBlank()) {
            sb.append(' ').append(version);
        }
        return sb.toString();
    }

    public ServiceInfo withDetail(String key, String value) {
        Map<String, String> copy = new LinkedHashMap<>(details);
        copy.put(key, value);
        return new ServiceInfo(name, product, version, banner, confidence, copy);
    }

    public ServiceInfo withConfidence(Confidence c) {
        return new ServiceInfo(name, product, version, banner, Objects.requireNonNull(c), details);
    }

    public ServiceInfo withVersion(String newProduct, String newVersion) {
        return new ServiceInfo(name, newProduct, newVersion, banner, confidence, details);
    }
}
