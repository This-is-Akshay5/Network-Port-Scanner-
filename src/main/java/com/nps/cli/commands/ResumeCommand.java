package com.nps.cli.commands;

import com.nps.analysis.SecurityAnalyzer;
import com.nps.cli.CliArgs;
import com.nps.cli.TerminalListener;
import com.nps.detection.ServiceDetector;
import com.nps.exceptions.UsageException;
import com.nps.models.AddressFamily;
import com.nps.models.ResultFilter;
import com.nps.models.ScanOptions;
import com.nps.models.ScanRequest;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
import com.nps.models.Target;
import com.nps.scanner.ScanEngine;
import com.nps.scanner.ScanStats;
import com.nps.scanner.raw.RawBackendStatus;
import com.nps.scanner.raw.RawScanner;
import com.nps.storage.ScanRepository;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * {@code nps resume}: continue an interrupted scan, skipping stored probes.
 *
 * <p>{@code --max-duration} is supported consistently with {@code nps scan}:
 * one overall deadline, a timer created before the scan starts and an outer
 * {@code finally} that shuts it down on every path.
 */
public final class ResumeCommand {

    private final CommandContext context;

    public ResumeCommand(CommandContext context) {
        this.context = context;
    }

    public int run(CliArgs args) {
        args.allowOnly("scan-id", "open-only", "state", "service", "severity", "host",
                "port-range", "verbose", "output", "format", "overwrite", "color", "log-level",
                "max-duration");
        long scanId = args.longValue("scan-id", -1L);
        if (scanId <= 0) {
            throw new UsageException("--scan-id is required");
        }
        int maxDurationSeconds = args.intValue("max-duration", 0);
        if (maxDurationSeconds < 0) {
            throw new UsageException("--max-duration must not be negative");
        }
        if (maxDurationSeconds > 604_800) {
            throw new UsageException("--max-duration must be at most 604800 seconds (7 days)");
        }
        ScanRepository repository = context.repository();
        ScanRepository.PersistedRequest persisted = repository.persistedRequest(scanId)
                .orElseThrow(() -> new UsageException("scan " + scanId + " was not found"));
        ScanOptions options = ScanOptions.fromMap(persisted.options());
        List<Integer> portList = persisted.ports();
        if (portList.isEmpty()) {
            throw new UsageException("scan " + scanId + " has no stored port list");
        }

        List<Target> targets = new ArrayList<>();
        for (ScanRepository.TargetRow row : repository.targets(scanId)) {
            if ("scanned".equals(row.status()) || "resumed".equals(row.status())) {
                targets.add(row.toTarget());
            }
        }
        if (targets.isEmpty()) {
            throw new UsageException("scan " + scanId + " has no stored targets");
        }
        if (options.technique().requiresRawBackend()) {
            for (Target target : targets) {
                if (target.family() == AddressFamily.IPV6) {
                    throw new com.nps.exceptions.CapabilityException(
                            "stored raw scan targets IPv6 (" + target.cleanAddressText()
                                    + "), which this backend does not support",
                            "Raw IPv6 requires NDP next-hop resolution and IPv6 pseudo-header checksums.");
                }
            }
            RawBackendStatus status = RawScanner.probe(options.interfaceName());
            if (!status.available()) {
                throw new com.nps.exceptions.CapabilityException(
                        "raw scanning (" + options.technique().id() + ") is unavailable: "
                                + status.detail(), status.prerequisite());
            }
        }
        ResultFilter filter = Filters.fromArgs(args);
        ScanRequest request = new ScanRequest(targets, portList, options,
                persisted.record().targetSpec(), persisted.record().portSpec(),
                ScanTechnique.parse(persisted.record().requestedTechnique()));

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
                context.control().expire();
            }, maxDurationSeconds, TimeUnit.SECONDS);
        }

        try {
            ResultFilter display = filter.isNoop() ? Filters.terminalDefault() : filter;
            TerminalListener terminal = new TerminalListener(scanId, context.ansi(), context.out(),
                    display, System.console() != null, args.flag("verbose"));
            try (com.nps.storage.ScanLease lease = repository.attach(scanId)) {
                PersistingListener boundListener = new PersistingListener(lease, terminal);
                ServiceDetector detector = new ServiceDetector(options.timeoutMs(),
                        options.readTimeoutMs());
                ScanEngine engine = new ScanEngine(request, context.control(), lease, boundListener,
                        detector, new SecurityAnalyzer(), target -> repository.completedPorts(scanId,
                                target.address().getHostAddress()), true);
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
                            new UsageException("--output requires --format"));
                    var path = context.exportManager().export(
                            com.nps.reporting.ReportData.load(repository, scanId, filter), format,
                            context.configStore().load().outputDirectory(),
                            args.value("output").orElse(null), args.flag("overwrite"));
                    context.out().println(context.ansi().dim("report: " + path));
                }
                return 0;
            }
        } finally {
            if (deadlineTimer != null) {
                deadlineTimer.shutdownNow();
            }
        }
    }
}
