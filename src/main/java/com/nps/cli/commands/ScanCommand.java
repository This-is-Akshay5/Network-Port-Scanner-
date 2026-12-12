package com.nps.cli.commands;

import com.nps.analysis.SecurityAnalyzer;
import com.nps.cli.CliArgs;
import com.nps.cli.TerminalListener;
import com.nps.cli.TerminalOutput;
import com.nps.config.AppConfig;
import com.nps.detection.ServiceDetector;
import com.nps.discovery.DiscoveryResult;
import com.nps.discovery.DiscoveryService;
import com.nps.discovery.MulticastDiscovery;
import com.nps.exceptions.CapabilityException;
import com.nps.exceptions.UsageException;
import com.nps.models.AddressFamily;
import com.nps.models.DiscoveryMode;
import com.nps.models.IpPreference;
import com.nps.models.Protocol;
import com.nps.models.ResultFilter;
import com.nps.models.ScanOptions;
import com.nps.models.ScanRequest;
import com.nps.models.ScanTechnique;
import com.nps.models.Target;
import com.nps.network.PortParser;
import com.nps.network.TargetParser;
import com.nps.reporting.ReportData;
import com.nps.scanner.ProbeBudget;
import com.nps.scanner.ScanEngine;
import com.nps.scanner.ScanStats;
import com.nps.scanner.raw.RawBackendStatus;
import com.nps.scanner.raw.RawFallback;
import com.nps.scanner.raw.RawScanner;
import com.nps.storage.ScanRepository;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * {@code nps scan}: resolve targets and ports, then run a full scan.
 *
 * <p>{@code --max-duration} is one reliable lifecycle for every command mode:
 * normal scans, {@code --discover} only and {@code --multicast} discovery all
 * share one overall deadline, the timer is created before any work starts, and
 * an outer {@code finally} shuts it down after database-open failure,
 * initialization failure, scan failure, export failure and normal completion.
 */
public final class ScanCommand {

    private final CommandContext context;

    public ScanCommand(CommandContext context) {
        this.context = context;
    }

    public int run(CliArgs args) {
        args.allowOnly("target", "targets-file", "ports", "top-ports", "scan-type", "protocol",
                "timeout", "read-timeout", "retries", "threads", "rate", "no-ping", "ipv4", "ipv6",
                "service-detection", "banner-grab", "open-only", "state", "service", "severity",
                "host", "port-range", "max-targets", "interface", "verbose",
                "output", "format", "overwrite", "discover", "resume", "color", "log-level",
                "max-probes", "allow-large-scan", "max-duration", "multicast", "reverse-dns",
                "fallback");
        if (args.has("resume")) {
            long scanId = args.longValue("resume", -1L);
            if (scanId <= 0) {
                throw new UsageException("--resume expects a scan id");
            }
            return new ResumeCommand(context).run(CliArgs.of("resume",
                    java.util.Map.of("scan-id", Long.toString(scanId))));
        }

        AppConfig base = context.configStore().load();
        boolean verbose = args.flag("verbose");
        ScanTechnique technique = resolveTechnique(args, base);
        IpPreference preference = resolveFamily(args, base);
        if (args.has("ipv4") && args.has("ipv6")) {
            throw new UsageException("--ipv4 and --ipv6 are mutually exclusive");
        }
        // A raw technique is never downgraded silently. Without --fallback the
        // scan fails with its prerequisite; with an explicit tcp-connect
        // fallback the requested and actual techniques are recorded separately.
        // Discovery-only and multicast commands resolve this here; a real scan
        // resolves it after target parsing so target-specific limitations win.
        ScanTechnique requestedTechnique = technique;
        boolean discoveryCommand = args.has("multicast") || args.flag("discover");
        RawBackendStatus rawStatus = technique.requiresRawBackend() && discoveryCommand
                ? RawScanner.probe(args.value("interface").orElse(base.interfaceName()))
                : null;
        RawFallback.Resolution rawResolution = technique.requiresRawBackend() && !discoveryCommand
                ? new RawFallback.Resolution(technique, technique, false, "")
                : resolveFallback(technique, rawStatus,
                        args.value("fallback").orElse(null));
        if (rawResolution.fallbackApplied()) {
            context.out().println(context.ansi().yellow("! ") + rawResolution.reason());
        }
        technique = rawResolution.effective();
        DiscoveryMode discovery = args.flag("no-ping") ? DiscoveryMode.NONE : base.discovery();
        int maxTargets = args.intValue("max-targets", base.maxTargets());

        // Validate and install the one overall deadline before any command mode
        // runs, so discovery-only and multicast discovery obey it too.
        int maxDurationSeconds = args.intValue("max-duration", 0);
        if (maxDurationSeconds < 0) {
            throw new UsageException("--max-duration must not be negative");
        }
        if (maxDurationSeconds > 604_800) {
            throw new UsageException("--max-duration must be at most 604800 seconds (7 days)");
        }
        ScheduledExecutorService deadlineTimer = null;
        if (maxDurationSeconds > 0) {
            context.control().setDeadline(Duration.ofSeconds(maxDurationSeconds));
            deadlineTimer = Executors.newSingleThreadScheduledExecutor(runnable -> {
                Thread thread = new Thread(runnable, "nps-deadline");
                thread.setDaemon(true);
                return thread;
            });
            ScheduledExecutorService timer = deadlineTimer;
            timer.schedule(() -> {
                context.out().println(context.ansi().yellow("! ")
                        + "scan deadline of " + maxDurationSeconds + "s reached; stopping");
                // Closes active sockets so blocked connect/read calls unwind now.
                context.control().expire();
            }, maxDurationSeconds, TimeUnit.SECONDS);
        }

        try {
            if (args.has("multicast")) {
                if (!args.flag("discover")) {
                    throw new UsageException("--multicast is a discovery operation; add --discover");
                }
                return multicastDiscovery(args, base);
            }

            List<String> targetSpecs = new ArrayList<>();
            for (String value : args.values("target")) {
                targetSpecs.addAll(TargetParser.splitSpecs(value));
            }
            TargetParser parser = new TargetParser(context.resolver());
            TargetParser.ParseResult parsed;
            if (args.has("targets-file") && args.has("target")) {
                throw new UsageException("use either --target or --targets-file, not both");
            }
            if (args.has("targets-file")) {
                Path file = Path.of(args.value("targets-file").orElseThrow());
                parsed = parser.parseHostlist(file, preference, maxTargets);
            } else {
                if (targetSpecs.isEmpty()) {
                    throw new UsageException("a target is required (--target <spec> or --targets-file <path>)");
                }
                parsed = parser.parse(targetSpecs, preference, maxTargets);
            }
            for (String warning : parsed.warnings()) {
                context.out().println(context.ansi().yellow("! ") + warning);
            }
            if (!parsed.errors().isEmpty()) {
                throw new UsageException("target errors: " + String.join("; ", parsed.errors()));
            }
            List<Target> parsedTargets = parsed.targets();
            if (parsedTargets.isEmpty()) {
                throw new UsageException("no valid targets");
            }
            // Reverse DNS is opt-in, bounded by the DNS timeout and resolved at
            // most once per target. A failed lookup leaves the target unchanged.
            List<Target> targets = args.flag("reverse-dns")
                    ? withReverseNames(parsedTargets) : parsedTargets;

            if (technique.requiresRawBackend() && !discoveryCommand) {
                // Probe and resolve the raw backend only after the targets are
                // known, so an unsupported target limitation is reported
                // accurately instead of a generic missing-privileges message.
                rawStatus = RawScanner.probe(args.value("interface").orElse(base.interfaceName()));
                try {
                    rawResolution = RawFallback.resolve(requestedTechnique, rawStatus,
                            args.value("fallback").orElse(null));
                } catch (CapabilityException generic) {
                    CapabilityException specific = targetLimitation(targets, requestedTechnique);
                    throw specific != null ? specific : generic;
                }
                if (rawResolution.fallbackApplied()) {
                    context.out().println(context.ansi().yellow("! ") + rawResolution.reason());
                }
                technique = rawResolution.effective();
                if (technique.requiresRawBackend()) {
                    CapabilityException specific = targetLimitation(targets, technique);
                    if (specific != null) {
                        throw specific;
                    }
                }
            }

            if (args.flag("discover")) {
                // The same validated option set drives discovery, so an explicit
                // --timeout and --interface are honoured in discovery-only mode.
                return discoverOnly(targets, discovery, buildOptions(args, base, technique, true),
                        verbose);
            }

            if (args.has("ports") && args.has("top-ports")) {
                throw new UsageException("use either --ports or --top-ports, not both");
            }
            String portSpec;
            if (args.has("top-ports")) {
                String top = args.value("top-ports").orElseThrow();
                portSpec = switch (top.trim().toLowerCase(java.util.Locale.ROOT)) {
                    case "common", "36" -> "common";
                    case "100", "top100" -> "top100";
                    case "1000", "top1000" -> "top1000";
                    case "full", "all" -> "full";
                    default -> throw new UsageException("--top-ports expects common, 100, 1000 or full");
                };
            } else {
                portSpec = args.value("ports").orElse(base.defaultPorts());
            }
            List<Integer> ports = PortParser.parse(portSpec);
            if (ports.size() > 65_535) {
                throw new UsageException("port list exceeds the full range");
            }

            long budget = args.longValue("max-probes", base.maxProbes());
            if (budget < 1) {
                throw new UsageException("--max-probes must be at least 1 (got " + budget + ")");
            }
            ProbeBudget.Plan plan = ProbeBudget.plan(targets.size(), ports.size(),
                    args.intValue("retries", base.retries()),
                    args.flag("service-detection") || args.flag("banner-grab"));
            context.out().println(context.ansi().dim(ProbeBudget.describe(plan, technique.id())));
            String budgetWarning = ProbeBudget.check(plan, budget, args.flag("allow-large-scan"));
            if (!budgetWarning.isBlank()) {
                context.out().println(context.ansi().yellow("! ") + budgetWarning);
            }

            ResultFilter filter = Filters.fromArgs(args);
            ScanOptions options = buildOptions(args, base, technique, false);
            if (technique.requiresRawBackend() && verbose) {
                context.out().println(context.ansi().dim("raw backend: " + rawStatus.summary()));
            }

            String targetSpec = String.join(",", targets.stream().map(t -> t.original()).toList());
            ScanRequest request = new ScanRequest(targets, ports, options, targetSpec, portSpec,
                    requestedTechnique);

            // The lease is acquired before any row is created and released on every
            // exit path. A rejected second scan never reaches the database and never
            // rebinds the active scan's results.
            try (com.nps.storage.ScanLease lease = context.repository().open(request)) {
                long scanId = lease.scanId();
                boolean progress = System.console() != null;
                ResultFilter display = filter.isNoop() ? Filters.terminalDefault() : filter;
                TerminalListener terminal = new TerminalListener(scanId, context.ansi(), context.out(),
                        display, progress, verbose);
                PersistingListener listener = new PersistingListener(lease, terminal);

                ServiceDetector detector = new ServiceDetector(options.timeoutMs(),
                        options.readTimeoutMs());
                SecurityAnalyzer analyzer = new SecurityAnalyzer();
                ScanEngine engine = new ScanEngine(request, context.control(), lease, listener,
                        detector, analyzer, null, false);
                try {
                    ScanStats stats;
                    try {
                        stats = engine.run();
                    } catch (RuntimeException e) {
                        lease.abort(e);
                        throw e;
                    }
                    lease.finish(stats.status(), stats.openPorts(), stats.closedPorts(),
                            stats.filteredPorts(), stats.errorPorts(), stats.finishedAt());
                    Summary.print(context, scanId, stats);

                    if (args.has("output")) {
                        String format = args.value("format").orElseThrow(() ->
                                new UsageException("--output requires --format"
                                        + " (txt, csv, json, xml, grepable)"));
                        Path path = context.exportManager().export(
                                ReportData.load(context.repository(), scanId, filter), format,
                                base.outputDirectory(), args.value("output").orElse(null),
                                args.flag("overwrite"));
                        context.out().println(context.ansi().dim("report: " + path));
                    }
                    return 0;
                } finally {
                    // Reclaimed after the scan, on failure, on export failure and
                    // on normal completion.
                    if (deadlineTimer != null) {
                        deadlineTimer.shutdownNow();
                    }
                }
            }
        } finally {
            // Covers database-open failure, initialization failure, scan failure,
            // export failure, early returns and normal completion.
            if (deadlineTimer != null) {
                deadlineTimer.shutdownNow();
            }
        }
    }

    private int multicastDiscovery(CliArgs args, AppConfig base) {
        String rawProtocol = args.value("multicast").orElseThrow();
        MulticastDiscovery.Protocol protocol;
        try {
            protocol = MulticastDiscovery.Protocol.parse(rawProtocol);
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
        int timeoutMs = Math.max(500, Math.min(args.intValue("timeout", base.timeoutMs() * 2),
                10_000));
        String interfaceName = args.value("interface").orElse(base.interfaceName());
        MulticastDiscovery discovery = new MulticastDiscovery();
        MulticastDiscovery.Outcome outcome = discovery.discoverOutcome(protocol, interfaceName,
                timeoutMs, context.control());
        var responses = outcome.responses();

        context.out().println(context.ansi().bold("Multicast discovery (" + protocol.id()
                + ")"));
        context.out().println(TerminalOutput.kv("Group", protocol.ipv4Group() + ":"
                + protocol.port()
                + (protocol.ipv6Group() == null ? "" : " / " + protocol.ipv6Group())));
        context.out().println(TerminalOutput.kv("Interface",
                interfaceName == null || interfaceName.isBlank() ? "system default"
                        : interfaceName));
        context.out().println(TerminalOutput.kv("Responses", Integer.toString(responses.size())));
        context.out().println(TerminalOutput.kv("Network operations",
                outcome.actualOperations() + " acquired, " + outcome.plannedOperations()
                        + " planned maximum"));
        context.out().println(TerminalOutput.kv("Requests", outcome.requestsSent()
                + " sent, " + outcome.responseLimit() + " reply bound"));
        context.out().println();
        if (responses.isEmpty()) {
            context.out().println(context.ansi().yellow("! ")
                    + "no " + protocol.id() + " multicast responses within " + timeoutMs
                    + " ms; this is inconclusive, not proof that no service exists");
        }
        for (MulticastDiscovery.Response response : responses) {
            String firstLine = com.nps.cli.TerminalText.singleLine(response.payload() == null ? ""
                    : response.payload().lines().findFirst().orElse(""));
            context.out().println(TerminalOutput.pad(response.source().getHostAddress(), 20)
                    + TerminalOutput.pad(Integer.toString(response.port()), 6)
                    + context.ansi().dim(firstLine.trim()));
        }
        for (String limitation : outcome.limitations()) {
            context.out().println(context.ansi().dim("  note: " + limitation));
        }
        return 0;
    }

    private static RawFallback.Resolution resolveFallback(ScanTechnique technique,
                                                          RawBackendStatus status,
                                                          String option) {
        try {
            return RawFallback.resolve(technique, status, option);
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
    }

    /** Accurate target-specific raw limitation, or {@code null} when none applies. */
    private static CapabilityException targetLimitation(List<Target> targets,
                                                         ScanTechnique technique) {
        for (Target target : targets) {
            if (target.family() == AddressFamily.IPV6) {
                return RawScanner.ipv6Unsupported(target);
            }
        }
        for (Target target : targets) {
            if (target.address().isLoopbackAddress()) {
                return RawScanner.loopbackUnsupported(target);
            }
        }
        return null;
    }

    private List<Target> withReverseNames(List<Target> targets) {
        List<Target> resolved = new ArrayList<>(targets.size());
        for (Target target : targets) {
            resolved.add(target.withReverseName(
                    context.resolver().reverse(target.address()).orElse(null)));
        }
        return resolved;
    }

    private int discoverOnly(List<Target> targets, DiscoveryMode discovery, ScanOptions options,
                             boolean verbose) {
        DiscoveryService service = new DiscoveryService(options.timeoutMs(),
                options.interfaceName());
        DiscoveryResult result = service.discover(targets, discovery, context.control());
        context.out().println(context.ansi().bold("Host discovery"));
        context.out().println(TerminalOutput.kv("Mode", discovery.id()));
        context.out().println(TerminalOutput.kv("Timeout", options.timeoutMs() + " ms"));
        context.out().println(TerminalOutput.kv("Interface", options.interfaceName() == null
                ? "system default" : options.interfaceName()));
        context.out().println(TerminalOutput.kv("Targets", Integer.toString(targets.size())));
        context.out().println(TerminalOutput.kv("Responsive", Integer.toString(result.alive().size())));
        for (String limitation : result.limitations()) {
            context.out().println(context.ansi().dim("  note: " + limitation));
        }
        context.out().println();
        for (Target target : targets) {
            boolean alive = result.isAlive(target);
            boolean checked = result.wasChecked(target.address());
            String evidence = result.evidenceFor(target.address());
            String status = alive ? context.ansi().green("up")
                    : checked ? context.ansi().yellow("no response")
                    : context.ansi().yellow("not checked");
            context.out().println(TerminalOutput.pad(target.displayHost(), 32) + status
                    + (verbose ? context.ansi().dim("  " + evidence) : ""));
        }
        return 0;
    }

    private ScanTechnique resolveTechnique(CliArgs args, AppConfig base) {
        String protocolValue = args.value("protocol").orElse(null);
        ScanTechnique technique;
        if (args.has("scan-type")) {
            technique = ScanTechnique.parse(args.value("scan-type").orElseThrow());
        } else if (protocolValue != null) {
            technique = switch (Protocol.parse(protocolValue)) {
                case TCP -> ScanTechnique.TCP_CONNECT;
                case UDP -> ScanTechnique.UDP;
            };
        } else {
            technique = ScanTechnique.parse(base.defaultScanType());
        }
        if (protocolValue != null) {
            Protocol parsed = Protocol.parse(protocolValue);
            if (parsed != technique.protocol()) {
                throw new UsageException("--protocol " + parsed.id()
                        + " conflicts with --scan-type " + technique.id());
            }
        }
        return technique;
    }

    private IpPreference resolveFamily(CliArgs args, AppConfig base) {
        if (args.flag("ipv4")) {
            return IpPreference.IPV4;
        }
        if (args.flag("ipv6")) {
            return IpPreference.IPV6;
        }
        return base.family();
    }

    private ScanOptions buildOptions(CliArgs args, AppConfig base, ScanTechnique technique,
                                     boolean discoveryOnly) {
        IpPreference preference = resolveFamily(args, base);
        DiscoveryMode discovery = args.flag("no-ping") ? DiscoveryMode.NONE : base.discovery();
        ResultFilter filter = Filters.fromArgs(args);
        try {
            return ScanOptions.builder()
                    .technique(technique)
                    .timeoutMs(args.intValue("timeout", base.timeoutMs()))
                    .readTimeoutMs(args.intValue("read-timeout", base.readTimeoutMs()))
                    .retries(args.intValue("retries", base.retries()))
                    .threads(args.intValue("threads", base.threads()))
                    .rateLimit(args.intValue("rate", base.rate()))
                    .serviceDetection(!discoveryOnly && args.flag("service-detection"))
                    .bannerGrab(!discoveryOnly && args.flag("banner-grab"))
                    .discovery(discovery)
                    .family(preference)
                    .maxTargets(args.intValue("max-targets", base.maxTargets()))
                    .interfaceName(args.value("interface").orElse(base.interfaceName()))
                    .verbose(args.flag("verbose"))
                    .filter(filter)
                    .build();
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
    }

    static Optional<InetAddress> resolveAddress(String value) {
        try {
            return Optional.of(InetAddress.getByName(value));
        } catch (IOException e) {
            return Optional.empty();
        }
    }
}
