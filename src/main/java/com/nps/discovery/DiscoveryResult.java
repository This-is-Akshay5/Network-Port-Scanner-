package com.nps.discovery;

import com.nps.models.Target;

import java.net.InetAddress;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Outcome of host discovery, including the evidence and its limitations.
 *
 * <p>Three negative categories are kept apart so a stopped discovery is never
 * reported as an unresponsive host:
 * <ul>
 *   <li>{@code unresponsive} — every permitted probe ran and none was answered;</li>
 *   <li>{@code unchecked} — no conclusion was reached because the scan was
 *       cancelled, the deadline expired, the discovery budget was exhausted or
 *       the probe failed with an error;</li>
 *   <li>{@code error} — an actual local/discovery error (also listed in
 *       {@code unchecked}, with the error text in the evidence).</li>
 * </ul>
 */
public record DiscoveryResult(Set<InetAddress> alive, Set<InetAddress> unresponsive,
                              Set<InetAddress> unchecked, Map<InetAddress, String> evidence,
                              List<String> limitations) {

    public DiscoveryResult {
        alive = alive == null ? Set.of() : Collections.unmodifiableSet(new LinkedHashSet<>(alive));
        unresponsive = unresponsive == null ? Set.of()
                : Collections.unmodifiableSet(new LinkedHashSet<>(unresponsive));
        unchecked = unchecked == null ? Set.of()
                : Collections.unmodifiableSet(new LinkedHashSet<>(unchecked));
        evidence = evidence == null ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(evidence));
        limitations = limitations == null ? List.of() : List.copyOf(limitations);
    }

    /** Backwards-compatible four-argument form: no unchecked category. */
    public DiscoveryResult(Set<InetAddress> alive, Set<InetAddress> unresponsive,
                           Map<InetAddress, String> evidence, List<String> limitations) {
        this(alive, unresponsive, Set.of(), evidence, limitations);
    }

    public boolean isAlive(Target target) {
        return alive.contains(target.address());
    }

    /** True when the target was actually probed and answered. */
    public boolean wasChecked(InetAddress address) {
        return !unchecked.contains(address);
    }

    /** True only when every permitted probe completed without a response. */
    public boolean isUnresponsive(InetAddress address) {
        return unresponsive.contains(address);
    }

    /** True when no conclusion was reached for the target. */
    public boolean isUnchecked(InetAddress address) {
        return unchecked.contains(address);
    }

    public String evidenceFor(InetAddress address) {
        return evidence.getOrDefault(address, "no discovery response");
    }

    public static DiscoveryResult allAlive(List<Target> targets, String reason) {
        Set<InetAddress> addresses = new LinkedHashSet<>();
        Map<InetAddress, String> evidence = new LinkedHashMap<>();
        for (Target target : targets) {
            addresses.add(target.address());
            evidence.put(target.address(), reason);
        }
        return new DiscoveryResult(addresses, Set.of(), Set.of(), evidence, List.of());
    }
}
