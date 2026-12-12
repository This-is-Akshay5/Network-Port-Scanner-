package com.nps.discovery;

import com.nps.exceptions.CapabilityException;
import com.nps.models.AddressFamily;
import com.nps.models.DiscoveryMode;
import com.nps.models.Target;
import com.nps.scanner.ProbeBudget;
import com.nps.scanner.ScanControl;
import com.nps.scanner.raw.RawScanner;

import java.io.IOException;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Controlled host discovery.
 *
 * <p>ICMP/TCP discovery needs no privileges. ARP discovery uses the packet
 * backend and therefore needs libpcap/Npcap plus capture privileges; when they
 * are missing the mode fails with the exact prerequisite instead of quietly
 * doing something else.
 *
 * <p>An unresponsive target is reported as such, never as "offline". Discovery
 * is also part of the scan lifecycle: cancellation and an overall deadline stop
 * new probes, close the active sockets, cancel outstanding futures, bound the
 * executor shutdown, and never turn an unattempted target into a definitive
 * negative result. Operators can bypass discovery entirely with {@code --no-ping}.
 *
 * <p>The overall deadline is one coherent budget for the whole discovery phase;
 * per-future timeouts are not accumulated. Every discovery network operation
 * reserves an operation from the discovery runtime budget before it starts.
 */
public final class DiscoveryService {

    /** Ports used for TCP reachability probes; a refusal is also proof of life. */
    private static final int[] TCP_PROBE_PORTS = {80, 443, 22, 445, 3389, 8080, 53};

    private final int timeoutMs;
    private final String interfaceName;
    private final int[] tcpProbePorts;
    private final SocketProbe socketProbe;

    /**
     * A TCP reachability probe. Production always uses the real socket probe;
     * tests substitute a deterministic blocking probe to exercise the overall
     * discovery deadline, socket registration and worker cancellation without
     * depending on a public or unreliable network host.
     */
    interface SocketProbe {
        Outcome tcpProbe(InetAddress address, int port, ScanControl control,
                         ProbeBudget.RuntimeBudget runtime, long deadlineNanos)
                throws InterruptedException;
    }

    public DiscoveryService(int timeoutMs, String interfaceName) {
        this(timeoutMs, interfaceName, TCP_PROBE_PORTS, null);
    }

    /** Visible for tests: allows a deterministic local discovery port. */
    DiscoveryService(int timeoutMs, String interfaceName, int[] tcpProbePorts) {
        this(timeoutMs, interfaceName, tcpProbePorts, null);
    }

    /** Visible for tests: injects a deterministic blocking TCP probe fixture. */
    DiscoveryService(int timeoutMs, String interfaceName, int[] tcpProbePorts,
                     SocketProbe socketProbe) {
        this.timeoutMs = Math.max(50, timeoutMs);
        this.interfaceName = interfaceName;
        this.tcpProbePorts = tcpProbePorts == null ? TCP_PROBE_PORTS : tcpProbePorts.clone();
        this.socketProbe = socketProbe == null ? this::tcpProbe : socketProbe;
    }

    public DiscoveryResult discover(List<Target> targets, DiscoveryMode mode, ScanControl control) {
        return discover(targets, mode, control, null);
    }

    /**
     * Discovers responsive hosts, reserving every network operation from the
     * shared discovery runtime budget.
     */
    public DiscoveryResult discover(List<Target> targets, DiscoveryMode mode, ScanControl control,
                                     ProbeBudget.RuntimeBudget runtime) {
        if (targets.isEmpty()) {
            return new DiscoveryResult(Set.of(), Set.of(), Set.of(), Map.of(), List.of());
        }
        if (mode == DiscoveryMode.NONE) {
            if (terminal(control)) {
                return notChecked(targets, control);
            }
            return DiscoveryResult.allAlive(targets, "discovery disabled (-Pn); target scanned directly");
        }
        if (terminal(control)) {
            return notChecked(targets, control);
        }
        if (mode == DiscoveryMode.ARP) {
            return arpDiscovery(targets, control, runtime);
        }
        return icmpTcpDiscovery(targets, mode, control, runtime);
    }

    // ------------------------------------------------------------------
    // Unattempted targets
    // ------------------------------------------------------------------

    private static boolean terminal(ScanControl control) {
        return control != null && (control.isCancelled() || control.isExpired());
    }

    private static String terminalReason(ScanControl control) {
        if (control == null) {
            return "no scan control was available";
        }
        if (control.isCancelled()) {
            return "scan cancelled before host discovery completed";
        }
        if (control.isExpired()) {
            return "discovery deadline reached before host discovery completed";
        }
        return "host discovery stopped";
    }

    private static DiscoveryResult notChecked(List<Target> targets, ScanControl control) {
        Set<InetAddress> unchecked = new LinkedHashSet<>();
        Map<InetAddress, String> evidence = new LinkedHashMap<>();
        String reason = "not checked: " + terminalReason(control);
        for (Target target : targets) {
            unchecked.add(target.address());
            evidence.put(target.address(), reason);
        }
        return new DiscoveryResult(Set.of(), Set.of(), unchecked, evidence, List.of(reason));
    }

    /** Remaining expiry information must never read as "host is offline". */
    private static String interruptionReason(ScanControl control, ProbeBudget.RuntimeBudget runtime,
                                              long deadlineNanos, String when) {
        if (control != null && control.isCancelled()) {
            return "not checked: scan cancelled " + when;
        }
        if ((control != null && control.isExpired()) || System.nanoTime() >= deadlineNanos) {
            return "not checked: discovery deadline reached " + when;
        }
        if (runtime != null && runtime.exhausted()) {
            return "not checked: discovery budget exhausted " + when;
        }
        return null;
    }

    private static String combine(CharSequence... parts) {
        StringBuilder combined = new StringBuilder();
        for (CharSequence part : parts) {
            if (part == null || part.isEmpty()) {
                continue;
            }
            if (!combined.isEmpty()) {
                combined.append("; ");
            }
            combined.append(part);
        }
        return combined.toString();
    }

    private static void markUnchecked(Target target, Set<InetAddress> unchecked,
                                      Map<InetAddress, String> evidence, String reason) {
        unchecked.add(target.address());
        evidence.put(target.address(), reason);
    }

    private static long remainingMillis(long deadlineNanos) {
        return Math.max(0L, (deadlineNanos - System.nanoTime()) / 1_000_000L);
    }

    private static int boundedTimeout(ScanControl control, int configured) {
        if (control == null) {
            return configured;
        }
        long remaining = control.remainingMillis();
        if (remaining == Long.MAX_VALUE) {
            return configured;
        }
        return (int) Math.max(1L, Math.min((long) configured, remaining));
    }

    /**
     * One coherent deadline for the whole discovery phase: the scan deadline
     * when one is configured, otherwise a bounded overall budget derived from
     * the per-probe timeout. Timeouts are never accumulated per future.
     */
    private long discoveryDeadlineNanos(ScanControl control) {
        if (control != null && control.hasDeadline()) {
            // Use the authoritative absolute deadline. Rebuilding it from the
            // whole-millisecond remaining time rounds down and can expire the
            // phase up to 1 ms before the scan deadline, returning "not
            // checked" while the scan control still reports RUNNING.
            long deadline = control.deadlineNanos();
            if (deadline != Long.MAX_VALUE) {
                return deadline;
            }
        }
        long overallMs = Math.min(600_000L, Math.max(500L, (long) timeoutMs * 3L + 2_000L));
        return System.nanoTime() + overallMs * 1_000_000L;
    }

    // ------------------------------------------------------------------
    // ARP discovery
    // ------------------------------------------------------------------

    private DiscoveryResult arpDiscovery(List<Target> targets, ScanControl control,
                                         ProbeBudget.RuntimeBudget runtime) {
        List<Inet4Address> candidates = new ArrayList<>();
        List<String> limitations = new ArrayList<>();
        for (Target target : targets) {
            if (target.address() instanceof Inet4Address v4) {
                candidates.add(v4);
            } else {
                limitations.add("ARP discovery is IPv4-only; IPv6 target "
                        + target.cleanAddressText() + " was probed with TCP discovery instead");
            }
        }
        Set<InetAddress> alive = new LinkedHashSet<>();
        Map<InetAddress, String> evidence = new LinkedHashMap<>();
        if (!candidates.isEmpty()) {
            try (RawScanner scanner = RawScanner.open(interfaceName, Math.min(timeoutMs, 100));
                 ScanControl.Registration registration = scannerRegistration(control, scanner)) {
                if (registration != null && registration.isClosed()) {
                    return notChecked(targets, control);
                }
                // The sweep itself reserves one discovery operation per request,
                // stops sending after cancellation/expiry and never waits longer
                // than the remaining scan deadline.
                int sweepTimeout = Math.max(500, boundedTimeout(control, timeoutMs));
                Set<InetAddress> arpAlive = scanner.arpSweep(candidates, sweepTimeout,
                        control, runtime);
                for (InetAddress address : arpAlive) {
                    alive.add(address);
                    evidence.put(address, "ARP reply received on " + scanner.interfaceName());
                }
                if (terminal(control)) {
                    Set<InetAddress> unchecked = new LinkedHashSet<>();
                    Map<InetAddress, String> uncheckedEvidence = new LinkedHashMap<>(evidence);
                    for (Inet4Address candidate : candidates) {
                        if (!alive.contains(candidate)) {
                            unchecked.add(candidate);
                            uncheckedEvidence.put(candidate,
                                    "not checked: " + terminalReason(control));
                        }
                    }
                    return assemble(targets, alive, unchecked, uncheckedEvidence, limitations);
                }
                if (runtime != null && runtime.exhausted()) {
                    Set<InetAddress> unchecked = new LinkedHashSet<>();
                    Map<InetAddress, String> uncheckedEvidence = new LinkedHashMap<>(evidence);
                    for (Inet4Address candidate : candidates) {
                        if (!alive.contains(candidate)) {
                            unchecked.add(candidate);
                            uncheckedEvidence.put(candidate,
                                    "not checked: discovery budget exhausted before the ARP reply");
                        }
                    }
                    return assemble(targets, alive, unchecked, uncheckedEvidence, limitations);
                }
            } catch (CapabilityException e) {
                throw new CapabilityException("ARP discovery is unavailable: " + e.getMessage(),
                        e.prerequisite());
            }
        }

        List<Target> ipv6Targets = targets.stream()
                .filter(t -> t.family() == AddressFamily.IPV6).toList();
        Set<InetAddress> unchecked = new LinkedHashSet<>();
        Map<InetAddress, String> merged = new LinkedHashMap<>(evidence);
        if (!ipv6Targets.isEmpty()) {
            if (terminal(control)) {
                for (Target target : ipv6Targets) {
                    markUnchecked(target, unchecked, merged,
                            "not checked: " + terminalReason(control));
                }
            } else {
                DiscoveryResult tcp = icmpTcpDiscovery(ipv6Targets, DiscoveryMode.TCP, control,
                        runtime);
                alive.addAll(tcp.alive());
                unchecked.addAll(tcp.unchecked());
                merged.putAll(tcp.evidence());
                limitations.addAll(tcp.limitations());
            }
        }
        if (!candidates.isEmpty()) {
            limitations.add("ARP only reaches hosts on the local IPv4 segment");
        }
        for (Inet4Address candidate : candidates) {
            if (!alive.contains(candidate) && !unchecked.contains(candidate)) {
                merged.putIfAbsent(candidate, "no ARP reply within the discovery window");
            }
        }
        return assemble(targets, alive, unchecked, merged, limitations);
    }

    private static ScanControl.Registration scannerRegistration(ScanControl control,
                                                                RawScanner scanner) {
        return control == null ? null : control.register(scanner);
    }

    /** Builds the result, keeping attempted-unresponsive and unchecked apart. */
    private static DiscoveryResult assemble(List<Target> targets, Set<InetAddress> alive,
                                             Set<InetAddress> unchecked,
                                             Map<InetAddress, String> evidence,
                                             List<String> limitations) {
        Set<InetAddress> unresponsive = new LinkedHashSet<>();
        Map<InetAddress, String> merged = new LinkedHashMap<>(evidence);
        for (Target target : targets) {
            InetAddress address = target.address();
            if (alive.contains(address)) {
                continue;
            }
            if (unchecked.contains(address)) {
                merged.putIfAbsent(address, "not checked: host discovery stopped before this target");
            } else {
                unresponsive.add(address);
                merged.putIfAbsent(address, "no response to ICMP or TCP discovery probes");
            }
        }
        return new DiscoveryResult(alive, unresponsive, unchecked, merged, limitations);
    }

    // ------------------------------------------------------------------
    // ICMP/TCP discovery
    // ------------------------------------------------------------------

    /** One TCP probe result: attempted=false means the target was not checked. */
    record Outcome(boolean alive, boolean attempted, String detail) {
    }

    private record ProbeResult(InetAddress address, boolean alive, boolean conclusive,
                                String evidence) {
    }

    private DiscoveryResult icmpTcpDiscovery(List<Target> targets, DiscoveryMode mode,
                                              ScanControl control,
                                              ProbeBudget.RuntimeBudget runtime) {
        Set<InetAddress> alive = new LinkedHashSet<>();
        Set<InetAddress> unchecked = new LinkedHashSet<>();
        Map<InetAddress, String> evidence = new LinkedHashMap<>();
        List<String> limitations = new ArrayList<>();

        long deadlineNanos = discoveryDeadlineNanos(control);
        AtomicInteger counter = new AtomicInteger();
        ThreadFactory factory = runnable -> {
            Thread thread = new Thread(runnable, "nps-discover-" + counter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
        int poolSize = Math.min(32, Math.max(1, targets.size()));
        ExecutorService pool = Executors.newFixedThreadPool(poolSize, factory);
        // Results are consumed in completion order, not submission order. A slow
        // early target therefore cannot hide a later target that already
        // answered: every completed probe is recorded before the deadline ends.
        CompletionService<ProbeResult> completion = new ExecutorCompletionService<>(pool);
        List<Target> submitted = new ArrayList<>();
        Map<Future<ProbeResult>, Target> pending = new LinkedHashMap<>();
        try {
            for (Target target : targets) {
                if (control != null && (control.isCancelled() || control.isExpired())
                        || System.nanoTime() >= deadlineNanos) {
                    break;
                }
                try {
                    Future<ProbeResult> future = completion.submit(() -> probe(target, mode,
                            control, runtime, deadlineNanos));
                    pending.put(future, target);
                    submitted.add(target);
                } catch (RejectedExecutionException e) {
                    break;
                }
            }
            Map<InetAddress, ProbeResult> completed = new LinkedHashMap<>();
            while (!pending.isEmpty()) {
                long remaining = deadlineNanos - System.nanoTime();
                if (control != null && (control.isCancelled() || control.isExpired())
                        || remaining <= 0) {
                    break;
                }
                Future<ProbeResult> future;
                try {
                    // Bounded poll in nanosecond slices: re-check the lifecycle
                    // and the deadline without accumulating per-future timeouts.
                    future = completion.poll(Math.min(250_000_000L, remaining),
                            TimeUnit.NANOSECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                if (future == null) {
                    continue;
                }
                Target target = pending.remove(future);
                ProbeResult result;
                try {
                    result = future.get();
                } catch (ExecutionException e) {
                    future.cancel(true);
                    markUnchecked(target, unchecked, evidence,
                            "not checked: discovery error ("
                                    + (e.getCause() == null ? "unknown"
                                            : e.getCause().getClass().getSimpleName()) + ")");
                    continue;
                } catch (CancellationException e) {
                    markUnchecked(target, unchecked, evidence,
                            "not checked: probe was cancelled");
                    continue;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                completed.put(target.address(), result);
            }
            // Assemble in target order so the reported order stays deterministic
            // even though the results arrived in completion order.
            for (Target target : targets) {
                ProbeResult result = completed.get(target.address());
                if (result == null) {
                    continue;
                }
                evidence.put(target.address(), result.evidence);
                if (result.alive) {
                    alive.add(target.address());
                } else if (result.conclusive) {
                    // attempted and unanswered: a genuine unresponsive result
                } else {
                    unchecked.add(target.address());
                }
            }
        } finally {
            for (Future<ProbeResult> future : pending.keySet()) {
                future.cancel(true);
            }
            // Drain the queue so a future that completed between the last poll
            // and the shutdown is not lost.
            while (completion.poll() != null) {
                // Cancelled results are ignored; their targets are unchecked.
            }
            // Bounded shutdown: no worker may keep probing after the terminal
            // state or the deadline, and the caller is never blocked for long.
            pool.shutdownNow();
            try {
                if (!pool.awaitTermination(2L, TimeUnit.SECONDS)) {
                    // Best effort: the workers are daemons and will exit.
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            // Enforce the authoritative scan deadline here so every registered
            // socket is closed even when no timer thread ran. A derived
            // per-phase budget must not expire the whole scan.
            if (control != null) {
                control.isExpired();
            }
        }

        String stopped = control != null && control.isCancelled() ? "scan cancelled"
                : Thread.currentThread().isInterrupted() ? "discovery interrupted"
                : "discovery deadline reached";
        for (Target target : submitted) {
            if (!alive.contains(target.address()) && !unchecked.contains(target.address())
                    && !evidence.containsKey(target.address())) {
                markUnchecked(target, unchecked, evidence,
                        "not checked: host discovery stopped before this target (" + stopped + ")");
            }
        }
        if (mode == DiscoveryMode.PING) {
            limitations.add("ICMP echo may be filtered; TCP probes cover common ports only");
            limitations.add("Use --no-ping to scan unresponsive targets anyway");
        }
        return assemble(targets, alive, unchecked, evidence, limitations);
    }

    private ProbeResult probe(Target target, DiscoveryMode mode, ScanControl control,
                              ProbeBudget.RuntimeBudget runtime, long deadlineNanos) {
        InetAddress address = target.address();
        String interrupted = interruptionReason(control, runtime, deadlineNanos, "before the probe");
        if (interrupted != null) {
            return new ProbeResult(address, false, false, interrupted);
        }

        StringBuilder evidence = new StringBuilder();
        boolean alive = false;

        if (mode == DiscoveryMode.PING) {
            interrupted = interruptionReason(control, runtime, deadlineNanos,
                    "before the ICMP probe");
            if (interrupted != null) {
                return new ProbeResult(address, false, false, interrupted);
            }
            if (runtime != null && !runtime.tryAcquire("discovery-icmp")) {
                return new ProbeResult(address, false, false,
                        "not checked: discovery budget exhausted before the ICMP probe");
            }
            int timeout = (int) Math.max(1L, Math.min((long) timeoutMs,
                    remainingMillis(deadlineNanos)));
            try {
                if (address.isReachable(timeout)) {
                    alive = true;
                    evidence.append("ICMP/echo reachability response");
                }
            } catch (IOException e) {
                evidence.append("ICMP unreachable (")
                        .append(e.getClass().getSimpleName()).append(")");
            }
            if (!alive) {
                interrupted = interruptionReason(control, runtime, deadlineNanos,
                        "after the ICMP probe");
                if (interrupted != null) {
                    return new ProbeResult(address, false, false,
                            combine(evidence, interrupted));
                }
            }
        }

        if (!alive) {
            for (int port : tcpProbePorts) {
                interrupted = interruptionReason(control, runtime, deadlineNanos,
                        "before the TCP probe");
                if (interrupted != null) {
                    return new ProbeResult(address, false, false,
                            combine(evidence, interrupted));
                }
                Outcome outcome;
                try {
                    outcome = socketProbe.tcpProbe(address, port, control, runtime,
                            deadlineNanos);
                } catch (InterruptedException e) {
                    // An interrupted worker stops probing; the target was not checked.
                    Thread.currentThread().interrupt();
                    return new ProbeResult(address, false, false,
                            combine(evidence, "not checked: discovery was interrupted during"
                                    + " the TCP probe"));
                }
                if (!outcome.attempted) {
                    return new ProbeResult(address, false, false,
                            combine(evidence, outcome.detail));
                }
                if (!evidence.isEmpty()) {
                    evidence.append("; ");
                }
                evidence.append("TCP ").append(port).append(": ").append(outcome.detail);
                if (outcome.alive) {
                    alive = true;
                    break;
                }
            }
        }

        // A deadline or cancellation racing with the last probe must not turn an
        // unattempted check into a definitive negative. Budget exhaustion is not
        // considered here: the loop above already returned as unchecked when a
        // probe could not be started, and a probe that did complete keeps its
        // result even when it consumed the last operation of the budget.
        String finalInterruption;
        if (control != null && control.isCancelled()) {
            finalInterruption = "not checked: scan cancelled after the last discovery probe";
        } else if ((control != null && control.isExpired())
                || System.nanoTime() >= deadlineNanos) {
            finalInterruption = "not checked: discovery deadline reached after the last discovery probe";
        } else {
            finalInterruption = null;
        }
        if (finalInterruption != null) {
            return new ProbeResult(address, false, false, combine(evidence, finalInterruption));
        }
        if (evidence.isEmpty()) {
            evidence.append(alive ? "host responded to discovery probes"
                    : "no response to ICMP or TCP discovery probes");
        }
        // conclusive: the target answered, or every permitted probe completed
        // without an answer. Any interruption above already returned early.
        return new ProbeResult(address, alive, true, evidence.toString());
    }

    private Outcome tcpProbe(InetAddress address, int port, ScanControl control,
                             ProbeBudget.RuntimeBudget runtime, long deadlineNanos) {
        long remaining = deadlineNanos - System.nanoTime();
        if (control != null && (control.isCancelled() || control.isExpired()) || remaining <= 0) {
            return new Outcome(false, false, "not checked: discovery stopped before the TCP probe");
        }
        Socket socket = new Socket();
        ScanControl.Registration registration = null;
        try {
            registration = control == null ? null : control.register(socket);
            if (registration != null && registration.isClosed()) {
                return new Outcome(false, false,
                        "not checked: " + terminalReason(control));
            }
            if (runtime != null && !runtime.tryAcquire("discovery-tcp")) {
                return new Outcome(false, false,
                        "not checked: discovery budget exhausted before the TCP probe");
            }
            int timeout = (int) Math.max(1L, Math.min((long) timeoutMs,
                    remainingMillis(deadlineNanos)));
            socket.connect(new InetSocketAddress(address, port), timeout);
            return new Outcome(true, true, "connection established");
        } catch (SocketTimeoutException e) {
            return new Outcome(false, true, "timeout");
        } catch (ConnectException e) {
            // A refusal proves the host is up.
            return new Outcome(true, true, "connection refused (host responded)");
        } catch (NoRouteToHostException e) {
            return new Outcome(false, true, "no route to host");
        } catch (IOException | SecurityException e) {
            // A socket closed by cancellation or deadline expiry is not a remote
            // network result: the target was not checked, not proven offline.
            String stopped = interruptionReason(control, runtime, deadlineNanos,
                    "during the TCP probe");
            if (stopped != null) {
                return new Outcome(false, false, combine("", stopped));
            }
            return new Outcome(false, true, e.getClass().getSimpleName());
        } finally {
            if (registration != null) {
                registration.close();
            } else {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // Already closed.
                }
            }
        }
    }
}
