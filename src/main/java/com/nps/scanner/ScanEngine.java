package com.nps.scanner;

import com.nps.analysis.SecurityAnalyzer;
import com.nps.detection.ServiceDetector;
import com.nps.discovery.DiscoveryResult;
import com.nps.discovery.DiscoveryService;
import com.nps.exceptions.CapabilityException;
import com.nps.exceptions.StorageException;
import com.nps.models.AddressFamily;
import com.nps.models.Confidence;
import com.nps.models.Finding;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanOptions;
import com.nps.models.ScanProgress;
import com.nps.models.ScanRequest;
import com.nps.models.ScanResult;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
import com.nps.models.ServiceInfo;
import com.nps.models.Target;
import com.nps.network.PortPresets;
import com.nps.network.RateLimiter;
import com.nps.scanner.raw.RawBackendStatus;
import com.nps.scanner.raw.RawScanner;
import com.nps.scanner.tcp.TcpConnectScanner;
import com.nps.scanner.udp.UdpScanner;
import com.nps.storage.ScanSink;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

/**
 * Scan orchestrator: discovery, bounded worker pool, rate limiting, raw or socket
 * probe routing, streaming persistence, service enrichment and local analysis.
 *
 * <p>Memory is bounded: results are streamed to the sink instead of being
 * accumulated, and the executor queue is capped with a caller-runs backpressure
 * policy. No thread is ever created per port.
 */
public final class ScanEngine {

    private final ScanRequest request;
    private final ScanControl control;
    private final ScanSink sink;
    private final ScanListener listener;
    private final ServiceDetector detector;
    private final SecurityAnalyzer analyzer;
    private final Function<Target, Set<Integer>> completedPorts;
    private final boolean resumed;

    private final AtomicLong completed = new AtomicLong();
    private final AtomicLong open = new AtomicLong();
    private final AtomicLong closed = new AtomicLong();
    private final AtomicLong filtered = new AtomicLong();
    private final AtomicLong errors = new AtomicLong();
    private final AtomicLong skipped = new AtomicLong();

    private final RateLimiter limiter;
    /** Serialises result acceptance against the final flush and stats snapshot. */
    private final Object completionLock = new Object();
    private boolean acceptingResults = true;
    private final List<String> warnings = new ArrayList<>();
    private final java.util.concurrent.atomic.AtomicReference<String> persistenceError =
            new java.util.concurrent.atomic.AtomicReference<>();
    private volatile boolean interrupted;

    public ScanEngine(ScanRequest request, ScanControl control, ScanSink sink,
                      ScanListener listener, ServiceDetector detector,
                      SecurityAnalyzer analyzer, Function<Target, Set<Integer>> completedPorts,
                      boolean resumed) {
        this.request = request;
        this.control = control;
        this.sink = sink;
        this.listener = listener;
        this.detector = detector;
        this.analyzer = analyzer;
        this.completedPorts = completedPorts;
        this.resumed = resumed;
        this.limiter = new RateLimiter(request.options().rateLimit());
    }

    public ScanStats run() {
        Instant started = Instant.now();
        // Elapsed time and ETA use a monotonic clock; wall-clock instants are
        // still recorded in the stored scan metadata.
        ElapsedTimer elapsedTimer = new ElapsedTimer();
        ScanOptions options = request.options();
        ScanTechnique technique = options.technique();
        Protocol protocol = technique.protocol();
        List<Target> targets = request.targets();
        List<Integer> ports = request.ports();
        long totalProbes = (long) targets.size() * ports.size();
        String rawCapability = "";

        listener.onStart(technique.id(), protocol.id());

        ProbeBudget.Plan plan = ProbeBudget.plan(targets.size(), ports.size(),
                options.retries(), options.serviceDetection() || options.bannerGrab());
        ProbeBudget.RuntimeBudget runtime = new ProbeBudget.RuntimeBudget(plan.networkOperations());
        // A resumed scan skips discovery, so it must not report a planned
        // discovery budget it never intends to spend.
        long plannedDiscovery = resumed ? 0L
                : ProbeBudget.discoveryOperations(targets.size(), options.discovery());
        ProbeBudget.RuntimeBudget discoveryRuntime =
                new ProbeBudget.RuntimeBudget(plannedDiscovery);

        DiscoveryResult discovery;
        if (resumed) {
            discovery = DiscoveryResult.allAlive(targets, "resumed scan; host discovery skipped");
        } else if (options.discovery() == com.nps.models.DiscoveryMode.NONE) {
            discovery = DiscoveryResult.allAlive(targets, "host discovery disabled (-Pn)");
        } else {
            DiscoveryService discoveryService =
                    new DiscoveryService(options.timeoutMs(), options.interfaceName());
            discovery = discoveryService.discover(targets, options.discovery(), control,
                    discoveryRuntime);
            warnings.addAll(discovery.limitations());
        }

        int unresponsive = 0;
        List<Target> aliveTargets = new ArrayList<>();
        Map<Target, List<Integer>> pendingByTarget = new HashMap<>();
        for (Target target : targets) {
            boolean alive = resumed || discovery.isAlive(target);
            String evidence = resumed ? "resumed scan" : discovery.evidenceFor(target.address());
            if (alive) {
                aliveTargets.add(target);
                listener.onTarget(target, "scanned", evidence);
            } else if (resumed || discovery.wasChecked(target.address())) {
                unresponsive++;
                skipped.addAndGet(ports.size());
                listener.onTarget(target, "unresponsive", evidence);
            } else {
                skipped.addAndGet(ports.size());
                listener.onTarget(target, "not checked", evidence);
            }
        }

        if (technique.requiresRawBackend()) {
            RawBackendStatus status = RawScanner.probe(options.interfaceName());
            if (!status.available()) {
                throw new CapabilityException("raw scanning (" + technique.id() + ") is unavailable: "
                        + status.detail(), status.prerequisite());
            }
            rawCapability = status.summary();
            for (Target target : aliveTargets) {
                if (target.family() == AddressFamily.IPV6) {
                    throw new CapabilityException("raw scanning of IPv6 targets is not supported "
                            + "by this backend (" + target.cleanAddressText() + "); use --scan-type tcp-connect",
                            "Raw IPv6 requires NDP next-hop resolution and IPv6 pseudo-header checksums, "
                                    + "which this backend does not implement.");
                }
            }
        }

        for (Target target : aliveTargets) {
            Set<Integer> done = completedPorts == null ? Set.of() : completedPorts.apply(target);
            List<Integer> pending = new ArrayList<>(ports.size());
            for (int port : ports) {
                if (!done.contains(port)) {
                    pending.add(port);
                }
            }
            skipped.addAndGet(ports.size() - pending.size());
            if (!pending.isEmpty()) {
                pendingByTarget.put(target, pending);
            }
        }

        if (terminal()) {
            return finish(deadlineOrCancellation(), request.requestedTechnique().id(), technique,
                    protocol, targets.size(), aliveTargets.size(), unresponsive, totalProbes,
                    started, rawCapability, plan.networkOperations(), runtime.acquired(),
                    plannedDiscovery, discoveryRuntime.acquired());
        }

        ThreadFactory tickerFactory = runnable -> {
            Thread thread = new Thread(runnable, "nps-progress");
            thread.setDaemon(true);
            return thread;
        };
        ScheduledExecutorService ticker = Executors.newSingleThreadScheduledExecutor(tickerFactory);
        ticker.scheduleAtFixedRate(() -> {
            try {
                listener.onProgress(snapshot(totalProbes, elapsedTimer));
            } catch (RuntimeException ignored) {
                // A progress renderer must never break the scan.
            }
        }, 0L, 400L, TimeUnit.MILLISECONDS);

        try {
            if (technique.requiresRawBackend()) {
                runRaw(technique, pendingByTarget, options, rawCapability, runtime);
            } else {
                runSocket(technique, protocol, pendingByTarget, options, runtime);
            }
        } finally {
            ticker.shutdownNow();
            freezeResults();
        }

        // Interruption is a shutdown request, not a user cancellation and not a
        // remote network result: record it as INTERRUPTED, never CANCELLED.
        if (Thread.currentThread().isInterrupted()) {
            interrupted = true;
        }
        long plannedOperations = plan.networkOperations();
        long actualOperations = runtime.acquired();
        ScanStatus status = persistenceError.get() != null ? ScanStatus.FAILED
                : control.isCancelled() ? ScanStatus.CANCELLED
                : control.isExpired() ? ScanStatus.PARTIAL
                : interrupted ? ScanStatus.INTERRUPTED : ScanStatus.COMPLETED;
        return finish(status, request.requestedTechnique().id(), technique, protocol,
                targets.size(), aliveTargets.size(), unresponsive, totalProbes, started,
                rawCapability, plannedOperations, actualOperations, plannedDiscovery,
                discoveryRuntime.acquired());
    }

    /**
     * Stops accepting new results and flushes the buffer atomically with the
     * counter update in {@link #complete}. Without this lock a worker could
     * persist a result between its accept and its counter increment, leaving a
     * stored row that the final stats never counted (and allowing a straggler
     * to write after the scan finished).
     */
    private void freezeResults() {
        synchronized (completionLock) {
            acceptingResults = false;
            flushSink();
        }
    }

    /**
     * Flushes buffered results before the scan is marked complete. A failure here
     * means results were not durably stored, so the scan must not look complete.
     */
    private void flushSink() {
        try {
            sink.flush();
        } catch (StorageException e) {
            persistenceError.compareAndSet(null, e.getMessage());
            control.cancel();
            listener.onWarning("persistence failed; scan not marked complete: " + e.getMessage());
        } catch (RuntimeException e) {
            persistenceError.compareAndSet(null, e.getMessage());
            control.cancel();
            listener.onWarning("could not flush results: " + e.getMessage());
        }
    }

    private void runSocket(ScanTechnique technique, Protocol protocol,
                           Map<Target, List<Integer>> pendingByTarget, ScanOptions options,
                           ProbeBudget.RuntimeBudget runtime) {
        TcpConnectScanner tcp = new TcpConnectScanner(options.timeoutMs());
        UdpScanner udp = new UdpScanner(options.timeoutMs(), options.retries());

        int workers = Math.max(1, Math.min(options.threads(), estimateProbes(pendingByTarget)));
        ThreadFactory factory = new ThreadFactory() {
            private int counter;

            @Override
            public synchronized Thread newThread(Runnable runnable) {
                Thread thread = new Thread(runnable, "nps-worker-" + (++counter));
                thread.setDaemon(true);
                return thread;
            }
        };
        ThreadPoolExecutor executor = new ThreadPoolExecutor(workers, workers, 0L,
                TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(Math.max(16, workers * 2)),
                factory, new ThreadPoolExecutor.CallerRunsPolicy());

        try {
            for (Map.Entry<Target, List<Integer>> entry : pendingByTarget.entrySet()) {
                Target target = entry.getKey();
                for (int port : entry.getValue()) {
                    if (control.isCancelled() || control.isExpired()) {
                        break;
                    }
                    try {
                        executor.execute(() -> probe(technique, protocol, tcp, udp, target, port,
                                options.serviceDetection() || options.bannerGrab(), runtime));
                    } catch (RejectedExecutionException e) {
                        break;
                    }
                }
            }
            if (terminal()) {
                // Cancellation/expiry drops queued work immediately.
                executor.shutdownNow();
                if (!awaitTermination(executor, 5L)) {
                    listener.onWarning("workers did not terminate within the bounded shutdown interval");
                }
            } else {
                // Normal completion waits for real work. A slow scan (rate limit
                // or long per-probe timeouts) must never be silently truncated
                // and then reported as complete.
                executor.shutdown();
                long remaining = control.hasDeadline() ? control.remainingMillis() : Long.MAX_VALUE;
                boolean finished = remaining == Long.MAX_VALUE
                        ? awaitForever(executor)
                        : awaitTermination(executor, remaining + 1_000L);
                if (!finished) {
                    executor.shutdownNow();
                    if (!awaitTermination(executor, 2L)) {
                        listener.onWarning("workers did not terminate within the bounded shutdown interval");
                    }
                }
            }
        } finally {
            if (terminal()) {
                // A failure during submission must still drop queued work.
                executor.shutdownNow();
            }
        }
    }

    private void probe(ScanTechnique technique, Protocol protocol, TcpConnectScanner tcp,
                       UdpScanner udp, Target target, int port, boolean detectServices,
                       ProbeBudget.RuntimeBudget runtime) {
        try {
            control.checkpoint();
            limiter.acquire();
            // A rate-limiter wait can outlive the control: re-check before any
            // network activity so a cancelled/expired scan never probes.
            control.checkpoint();
            int effectiveTimeout = effectiveTimeout(request.options().timeoutMs());
            ProbeOutcome outcome = technique == ScanTechnique.UDP
                    ? udp.scan(target, port, control, runtime)
                    : (runtime.tryAcquire("tcp-transport")
                            ? tcp.scan(target, port, effectiveTimeout, control)
                            : ProbeOutcome.error(target, port, Protocol.TCP, technique,
                                    "network-operation budget exhausted before the TCP probe", 0));
            if (technique != ScanTechnique.UDP) {
                int attempt = 0;
                while (outcome.state() == PortState.ERROR && attempt < request.options().retries()
                        && !control.isCancelled() && !control.isExpired()) {
                    attempt++;
                    control.checkpoint();
                    limiter.acquire();
                    if (!runtime.tryAcquire("tcp-retry")) {
                        break;
                    }
                    outcome = tcp.scan(target, port, effectiveTimeout(), control);
                }
            }
            complete(outcome, detectServices, runtime);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (RuntimeException e) {
            ProbeOutcome failure = ProbeOutcome.error(target, port, protocol, technique,
                    "probe failed: " + e.getClass().getSimpleName()
                            + (e.getMessage() == null ? "" : ": " + e.getMessage()), 0);
            complete(failure, false, runtime);
        }
    }

    private void runRaw(ScanTechnique technique, Map<Target, List<Integer>> pendingByTarget,
                        ScanOptions options, String capability,
                        ProbeBudget.RuntimeBudget runtime) {
        listener.onWarning("raw packet backend: " + capability);
        try (RawScanner scanner = RawScanner.open(options.interfaceName(),
                Math.min(options.timeoutMs(), 100));
             ScanControl.Registration registration = control.register(scanner)) {
            for (Map.Entry<Target, List<Integer>> entry : pendingByTarget.entrySet()) {
                if (control.isCancelled() || control.isExpired()) {
                    break;
                }
                Target target = entry.getKey();
                List<ProbeOutcome> outcomes;
                try {
                    outcomes = scanner.scan(target, entry.getValue(), technique, options.timeoutMs(),
                            options.retries(), limiter, control, runtime);
                } catch (CapabilityException e) {
                    throw e;
                } catch (RuntimeException e) {
                    listener.onWarning("raw scan of " + target.cleanAddressText() + " failed: "
                            + e.getMessage());
                    for (int port : entry.getValue()) {
                        complete(ProbeOutcome.error(target, port, Protocol.TCP, technique,
                                "raw scan failed: " + e.getMessage(), 0), false, runtime);
                    }
                    continue;
                }
                boolean detect = options.serviceDetection() || options.bannerGrab();
                for (ProbeOutcome outcome : outcomes) {
                    complete(outcome, detect, runtime);
                }
            }
        }
    }

    private void complete(ProbeOutcome outcome, boolean detectServices,
                          ProbeBudget.RuntimeBudget runtime) {
        try {
            ServiceInfo service = resolveService(outcome, detectServices, runtime);
            ScanResult result = new ScanResult(outcome.target(), outcome.port(), outcome.protocol(),
                    outcome.technique(), outcome.state(), service, outcome.evidence(),
                    Instant.now(), outcome.durationMs(), outcome.confidence(), outcome.error());
            // Findings are computed before the lock (pure local analysis) and
            // written inside it, so a finding can never land after the final
            // flush and be lost from the finished scan.
            List<Finding> findings = outcome.state() == PortState.OPEN
                    ? analyzer.analyze(result) : List.of();
            synchronized (completionLock) {
                if (!acceptingResults) {
                    // The scan is finishing; a late result must never be stored
                    // outside the final statistics or after the finish record.
                    return;
                }
                sink.accept(result);
                for (Finding finding : findings) {
                    sink.acceptFinding(finding);
                }
                updateCounters(outcome.state());
            }
            listener.onResult(result);
        } catch (StorageException e) {
            // Losing persisted results silently would make a broken scan look complete.
            persistenceError.compareAndSet(null, e.getMessage());
            control.cancel();
            listener.onWarning("persistence failed; stopping the scan instead of losing results: "
                    + e.getMessage());
        } catch (RuntimeException e) {
            listener.onWarning("could not record result for " + outcome.target().cleanAddressText()
                    + ":" + outcome.port() + " (" + e.getMessage() + ")");
        }
    }

    private ServiceInfo resolveService(ProbeOutcome outcome, boolean detectServices,
                                       ProbeBudget.RuntimeBudget runtime) {
        if (outcome.state() != PortState.OPEN) {
            return ServiceInfo.UNKNOWN;
        }
        ServiceInfo label = PortPresets.serviceName(outcome.port(), outcome.protocol().id())
                .map(name -> new ServiceInfo(name, null, null, "", Confidence.LOW,
                        Map.of("note", "port-based label only; no protocol evidence")))
                .orElse(ServiceInfo.UNKNOWN);
        if (!detectServices || !outcome.technique().supportsServiceDetection()
                || control.isExpired() || control.isCancelled()) {
            return label;
        }
        try {
            ServiceDetector.Detection detection = detector.detect(outcome.target(), outcome.port(),
                    outcome.protocol(), outcome.state(), control, runtime);
            if (detection.service().known()) {
                return detection.service();
            }
            if (!label.known()) {
                return detection.service();
            }
            return new ServiceInfo(label.name(), null, null, detection.service().banner(),
                    label.confidence(), detection.service().details());
        } catch (RuntimeException e) {
            return label;
        }
    }

    private void updateCounters(PortState state) {
        completed.incrementAndGet();
        switch (state) {
            case OPEN -> open.incrementAndGet();
            case CLOSED -> closed.incrementAndGet();
            case ERROR -> errors.incrementAndGet();
            default -> filtered.incrementAndGet();
        }
    }

    private ScanStats finish(ScanStatus status, String requestedTechnique, ScanTechnique technique,
                             Protocol protocol, int totalTargets, int scannedTargets,
                             int unresponsive, long totalProbes, Instant started,
                             String rawCapability, long plannedOperations, long actualOperations,
                             long plannedDiscovery, long actualDiscovery) {
        long skippedFinal = Math.max(skipped.get(), totalProbes - completed.get());
        Instant finished = Instant.now();
        ScanStatus finalStatus = persistenceError.get() == null ? status : ScanStatus.FAILED;
        ScanStats stats = new ScanStats(finalStatus, technique.id(), protocol.id(), totalTargets,
                scannedTargets, unresponsive, totalProbes, completed.get(), open.get(), closed.get(),
                filtered.get(), errors.get(), skippedFinal, started, finished,
                warnings, rawCapability, plannedOperations, actualOperations,
                plannedDiscovery, actualDiscovery, requestedTechnique);
        listener.onComplete(stats);
        return stats;
    }

    private ScanProgress snapshot(long totalProbes, ElapsedTimer elapsedTimer) {
        Duration elapsed = elapsedTimer.elapsed();
        long done = completed.get();
        double seconds = Math.max(0.001, elapsed.toMillis() / 1000.0);
        return new ScanProgress(totalProbes, done, open.get(), closed.get(), filtered.get(),
                errors.get(), skipped.get(), elapsed, done / seconds);
    }

    /** The configured timeout, narrowed to the time left before the deadline. */
    private int effectiveTimeout() {
        return effectiveTimeout(request.options().timeoutMs());
    }

    private int effectiveTimeout(int configured) {
        long remaining = control.remainingMillis();
        if (remaining == Long.MAX_VALUE) {
            return configured;
        }
        return (int) Math.max(1L, Math.min(configured, remaining));
    }

    private boolean terminal() {
        return control.isCancelled() || control.isExpired();
    }

    private ScanStatus deadlineOrCancellation() {
        return control.isCancelled() ? ScanStatus.CANCELLED
                : control.isExpired() ? ScanStatus.PARTIAL : ScanStatus.INTERRUPTED;
    }

    /** Waits for every worker at normal completion; interruption stops it. */
    private static boolean awaitForever(java.util.concurrent.ExecutorService executor) {
        try {
            return executor.awaitTermination(Long.MAX_VALUE, TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** Bounded wait used after terminal state or deadline expiry. */
    private static boolean awaitTermination(java.util.concurrent.ExecutorService executor,
                                             long millis) {
        try {
            return executor.awaitTermination(Math.max(1L, millis), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static int estimateProbes(Map<Target, List<Integer>> pending) {
        long count = 0;
        for (List<Integer> list : pending.values()) {
            count += list.size();
        }
        return (int) Math.min(Integer.MAX_VALUE, count);
    }
}
