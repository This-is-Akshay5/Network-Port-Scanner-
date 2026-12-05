package com.nps.cli.commands;

import com.nps.analysis.SecurityAnalyzer;
import com.nps.cli.TerminalOutput;
import com.nps.models.Finding;
import com.nps.models.PortState;
import com.nps.models.ResultFilter;
import com.nps.models.ScanResult;
import com.nps.scanner.ScanStats;

import java.util.List;
import java.util.Set;

/** Shared scan summary used by scan and resume. */
public final class Summary {

    private Summary() {
    }

    public static void print(CommandContext context, long scanId, ScanStats stats) {
        var out = context.out();
        var ansi = context.ansi();
        out.println();
        out.println(ansi.bold("Scan #" + scanId + " " + stats.status().label())
                + " in " + stats.durationText());
        out.println(TerminalOutput.kv("Targets", stats.scannedTargets() + " scanned, "
                + stats.unresponsiveTargets() + " unresponsive"));
        out.println(TerminalOutput.kv("Scan type", stats.techniqueText()));
        if (stats.fallbackApplied()) {
            out.println(ansi.yellow("! ") + "the requested " + stats.requestedTechnique()
                    + " scan could not run; these results are " + stats.technique()
                    + " results and are never reported as " + stats.requestedTechnique()
                    + " results");
        }
        out.println(TerminalOutput.kv("Probes", stats.completedProbes() + "/" + stats.totalProbes()
                + " (" + stats.skippedProbes() + " skipped)"));
        out.println(TerminalOutput.kv("Network operations", stats.actualOperations()
                + " acquired, " + stats.plannedOperations() + " planned maximum"));
        if (stats.plannedDiscoveryOperations() > 0) {
            out.println(TerminalOutput.kv("Discovery operations",
                    stats.actualDiscoveryOperations() + " acquired, "
                            + stats.plannedDiscoveryOperations() + " planned maximum"));
        }
        out.println(TerminalOutput.kv("States", stats.openPorts() + " open, " + stats.closedPorts()
                + " closed, " + stats.filteredPorts() + " filtered/uncertain, "
                + stats.errorPorts() + " errors"));
        List<ScanResult> open = context.repository().results(scanId,
                ResultFilter.all().withStates(Set.of(PortState.OPEN)));
        StringBuilder ports = new StringBuilder();
        for (ScanResult result : open) {
            if (!ports.isEmpty()) {
                ports.append(", ");
            }
            ports.append(result.port()).append('/').append(result.protocol().id());
            if (result.service() != null && result.service().known()) {
                ports.append(" (").append(result.service().name()).append(')');
            }
        }
        out.println(TerminalOutput.kv("Open ports", ports.isEmpty() ? "none" : ports.toString()));
        StringBuilder hosts = new StringBuilder();
        for (var row : context.repository().targets(scanId)) {
            if (row.reverseName() == null) {
                continue;
            }
            if (!hosts.isEmpty()) {
                hosts.append("; ");
            }
            hosts.append(row.address()).append(" -> ").append(row.reverseName());
        }
        if (!hosts.isEmpty()) {
            out.println(TerminalOutput.kv("Reverse names", hosts.toString()));
        }
        List<Finding> findings = context.repository().findings(scanId, ResultFilter.all());
        out.println(TerminalOutput.kv("Findings", SecurityAnalyzer.summarize(findings)));
        if (!findings.isEmpty()) {
            out.println(ansi.dim("  details: nps export --scan-id " + scanId + " --format json"));
        }
        if (!stats.rawCapability().isBlank()) {
            out.println(ansi.dim("  raw backend: " + stats.rawCapability()));
        }
        for (String warning : stats.warnings()) {
            out.println(ansi.yellow("! ") + warning);
        }
    }
}
