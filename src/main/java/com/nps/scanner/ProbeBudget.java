package com.nps.scanner;

import com.nps.exceptions.UsageException;
import com.nps.models.DiscoveryMode;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Explicit probe budget for a scan plan.
 *
 * <p>{@code targets × ports} is the <em>port-check</em> budget, not the total
 * number of network operations: retries, service detection, TLS inspection and
 * the two legacy TLS attempts performed during HTTPS detection all add real
 * operations. The plan shows each maximum with saturating arithmetic and is
 * refused above the configured limits unless the operator passes the deliberate
 * override. A scan is never silently truncated.
 *
 * <p>{@link RuntimeBudget} enforces the same limit at the point an operation
 * starts. Acquisition is a thread-safe compare-and-set loop, so concurrent
 * workers cannot exceed the limit, no counter overflows, and no operation is
 * started after the budget is exhausted. Cancellation and deadline handling
 * remain separate and take priority over the budget.
 */
public final class ProbeBudget {

    /** Default port-check budget for one scan. */
    public static final long DEFAULT_MAX_PROBES = 500_000L;

    /** Hard ceiling for the derived network-operation plan. */
    public static final long MAX_NETWORK_OPERATIONS = 5_000_000L;

    /** TLS operations performed by one HTTPS service-detection probe. */
    public static final int TLS_OPERATIONS_PER_HTTPS_PROBE = 3;

    /** TCP reachability probes one target may receive during discovery. */
    public static final int DISCOVERY_TCP_PROBES = 7;

    private ProbeBudget() {
    }

    /**
     * Transparent resource plan for a scan.
     *
     * <p>{@code portChecks} are the probes for {@code targets × ports}.
     * Transport attempts include retries. Service detection is one connection per
     * port check at most. HTTPS detection performs the primary TLS handshake plus
     * the TLS 1.1 and TLS 1.0 legacy attempts, so TLS inspection is planned as
     * three operations per service-detection probe. Every count saturates
     * instead of overflowing.
     */
    public record Plan(long portChecks, long transportAttempts, long serviceDetectionOperations,
                       long tlsInspectionOperations, long networkOperations) {

        public Plan {
            if (portChecks < 0 || transportAttempts < 0 || serviceDetectionOperations < 0
                    || tlsInspectionOperations < 0 || networkOperations < 0) {
                throw new IllegalArgumentException("planned counts must not be negative");
            }
        }
    }

    /**
     * Planned discovery network operations. PING performs one ICMP reachability
     * probe plus up to {@value #DISCOVERY_TCP_PROBES} TCP probes per target; TCP
     * performs only the TCP probes; ARP sends one request per IPv4 target. The
     * IPv6 fallback for ARP targets is not known at plan time, so the ARP figure
     * is a conservative lower bound and is documented as such.
     */
    public static long discoveryOperations(long targets, DiscoveryMode mode) {
        if (mode == null || mode == DiscoveryMode.NONE || targets <= 0) {
            return 0L;
        }
        long perTarget = switch (mode) {
            case ARP -> 1L;
            case PING -> 1L + DISCOVERY_TCP_PROBES;
            case TCP -> DISCOVERY_TCP_PROBES;
            default -> 0L;
        };
        if (perTarget == 0L) {
            return 0L;
        }
        return saturatingMultiply(targets, perTarget);
    }

    public static Plan plan(long targets, long ports, int retries, boolean serviceDetection) {
        long portChecks = planned(targets, ports);
        long transportAttempts = saturatingMultiply(portChecks, Math.max(1L, retries + 1L));
        long detections = serviceDetection ? portChecks : 0L;
        long tls = serviceDetection
                ? saturatingMultiply(portChecks, TLS_OPERATIONS_PER_HTTPS_PROBE) : 0L;
        long operations = saturatingAdd(transportAttempts, saturatingAdd(detections, tls));
        return new Plan(portChecks, transportAttempts, detections, tls, operations);
    }

    /** Planned port checks, saturated instead of overflowing. */
    public static long planned(long targets, long ports) {
        return saturatingMultiply(targets, ports);
    }

    /** Saturating multiplication; never wraps to a negative or small number. */
    public static long saturatingMultiply(long left, long right) {
        if (left < 0 || right < 0) {
            throw new IllegalArgumentException("counts must not be negative");
        }
        if (left == 0 || right == 0) {
            return 0L;
        }
        try {
            return Math.multiplyExact(left, right);
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    public static long saturatingAdd(long left, long right) {
        if (left < 0 || right < 0) {
            throw new IllegalArgumentException("counts must not be negative");
        }
        try {
            return Math.addExact(left, right);
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    /**
     * Checks a planned scan against the port-check budget.
     *
     * @return a warning for an authorised large scan, or an empty string
     * @throws UsageException when the plan exceeds the budget without the override
     */
    public static String check(long plannedProbes, long budget, boolean explicitOverride) {
        if (budget < 1) {
            throw new IllegalArgumentException("probe budget must be positive");
        }
        if (plannedProbes > budget) {
            if (!explicitOverride) {
                throw new UsageException("planned probes " + plannedProbes
                        + " exceed the probe budget of " + budget
                        + "; narrow the target or port list, or pass --allow-large-scan after"
                        + " confirming you are authorised to scan it (the plan is never truncated)");
            }
            return "probe budget exceeded deliberately: " + plannedProbes + " > " + budget
                    + " (--allow-large-scan)";
        }
        return "";
    }

    /**
     * Enforces the port-check budget and the derived network-operation ceiling.
     * A scan is never silently truncated; the operator must use the explicit
     * override after confirming authorisation.
     */
    public static String check(Plan plan, long portCheckBudget, boolean explicitOverride) {
        if (plan == null) {
            throw new IllegalArgumentException("plan is required");
        }
        String warning = check(plan.portChecks(), portCheckBudget, explicitOverride);
        if (plan.networkOperations() > MAX_NETWORK_OPERATIONS) {
            if (!explicitOverride) {
                throw new UsageException("planned network operations " + plan.networkOperations()
                        + " exceed the network-operation ceiling of " + MAX_NETWORK_OPERATIONS
                        + "; narrow the target or port list, or pass --allow-large-scan after"
                        + " confirming you are authorised to scan it");
            }
            warning = (warning.isBlank() ? "" : warning + "; ")
                    + "network-operation ceiling exceeded deliberately: "
                    + plan.networkOperations();
        }
        return warning;
    }

    /** One-line display of every planned maximum, for the pre-scan plan line. */
    public static String describe(Plan plan, String technique) {
        return "planned port checks: " + plan.portChecks()
                + "; maximum transport attempts: " + plan.transportAttempts()
                + "; maximum service detections: " + plan.serviceDetectionOperations()
                + "; maximum TLS inspections: " + plan.tlsInspectionOperations()
                + "; maximum network operations: " + plan.networkOperations()
                + " (" + technique + ")";
    }

    /**
     * Runtime operation accounting. One budget is created per scan and shared by
     * every worker; each network operation must acquire before it starts.
     */
    public static final class RuntimeBudget {

        private final long limit;
        private final AtomicLong acquired = new AtomicLong();
        private final AtomicLong denied = new AtomicLong();
        private final Map<String, AtomicLong> byKind = new ConcurrentHashMap<>();

        public RuntimeBudget(long limit) {
            if (limit < 0) {
                throw new IllegalArgumentException("runtime budget must not be negative");
            }
            this.limit = limit;
        }

        public long limit() {
            return limit;
        }

        /**
         * Reserves one operation of {@code kind}.
         *
         * @return true when the operation may start, false when the budget is
         *         exhausted
         */
        public boolean tryAcquire(String kind) {
            while (true) {
                long current = acquired.get();
                if (current >= limit) {
                    denied.incrementAndGet();
                    return false;
                }
                long next = current == Long.MAX_VALUE ? Long.MAX_VALUE : current + 1;
                if (acquired.compareAndSet(current, next)) {
                    byKind.computeIfAbsent(kind, ignored -> new AtomicLong()).incrementAndGet();
                    return true;
                }
            }
        }

        public long acquired() {
            return acquired.get();
        }

        public long denied() {
            return denied.get();
        }

        /** Actual operations acquired, by category. */
        public Map<String, Long> actualByKind() {
            Map<String, Long> snapshot = new java.util.TreeMap<>();
            byKind.forEach((kind, count) -> snapshot.put(kind, count.get()));
            return snapshot;
        }

        /** True when no further operation can start. */
        public boolean exhausted() {
            return acquired.get() >= limit;
        }
    }
}
