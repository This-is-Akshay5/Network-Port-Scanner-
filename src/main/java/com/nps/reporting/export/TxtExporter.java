package com.nps.reporting.export;

import com.nps.models.Finding;
import com.nps.models.ScanRecord;
import com.nps.models.ScanResult;
import com.nps.reporting.ReportData;
import com.nps.storage.ScanRepository;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** Plain text report with aligned columns and no terminal color codes. */
public final class TxtExporter implements Exporter {

    @Override
    public String format() {
        return "txt";
    }

    @Override
    public String extension() {
        return "txt";
    }

    @Override
    public void write(ReportData data, Path destination) throws IOException {
        try (Writer out = Files.newBufferedWriter(destination, StandardCharsets.UTF_8);
             BufferedWriter writer = new BufferedWriter(out)) {
            ScanRecord scan = data.scan();
            writer.write("NPS - NETWORK PORT SCANNER");
            writer.newLine();
            writer.write("Report for scan #" + scan.id());
            writer.newLine();
            writer.newLine();
            writer.write(pad("Target", 24) + " : " + scan.targetSpec());
            writer.newLine();
            writer.write(pad("Scan type", 24) + " : " + scan.technique() + " (" + scan.protocol() + ")");
            writer.newLine();
            if (scan.fallbackApplied()) {
                writer.write(pad("Requested type", 24) + " : " + scan.requestedTechnique()
                        + " (unavailable; results below are " + scan.technique() + ")");
                writer.newLine();
            }
            writer.write(pad("Ports", 24) + " : " + scan.portSpec());
            writer.newLine();
            writer.write(pad("Started", 24) + " : " + scan.startedAt());
            writer.newLine();
            writer.write(pad("Finished", 24) + " : "
                    + (scan.finishedAt() == null ? "-" : scan.finishedAt()));
            writer.newLine();
            writer.write(pad("Duration", 24) + " : " + scan.durationText());
            writer.newLine();
            writer.write(pad("Status", 24) + " : " + scan.status().label());
            writer.newLine();
            for (ScanRepository.TargetRow target : data.targets()) {
                if (!"scanned".equals(target.status())) {
                    writer.write(pad("Discovery", 24) + " : " + target.original() + " -> "
                            + target.status() + " (" + target.evidence() + ")");
                    writer.newLine();
                }
                if (target.reverseName() != null) {
                    writer.write(pad("Reverse name", 24) + " : " + target.address() + " -> "
                            + target.reverseName());
                    writer.newLine();
                }
            }
            writer.newLine();

            if (data.results().isEmpty()) {
                writer.write("No port results were recorded.");
                writer.newLine();
            } else {
                List<ScanResult> ordered = new ArrayList<>(data.results());
                ordered.sort(Comparator.comparing((ScanResult r) -> r.target().address().getHostAddress())
                        .thenComparingInt(ScanResult::port)
                        .thenComparing(r -> r.protocol().id()));
                writer.write(String.format("%-7s %-10s %-10s %-20s %s",
                        "PORT", "STATE", "SERVICE", "VERSION", "EVIDENCE"));
                writer.newLine();
                writer.write("-".repeat(100));
                writer.newLine();
                for (ScanResult result : ordered) {
                    String version = result.service() == null ? "" : result.service().describe();
                    writer.write(String.format("%-7s %-10s %-10s %-20s %s",
                            result.port() + "/" + result.protocol().id(),
                            result.state().label(),
                            result.service() == null ? "unknown" : result.service().name(),
                            truncate(version, 20),
                            truncate(result.evidence(), 60)));
                    writer.newLine();
                }
                writer.newLine();
                writer.write("Summary: " + data.openCount() + " open, " + data.closedCount()
                        + " closed, " + data.filteredCount() + " filtered, "
                        + data.errorCount() + " errors");
                writer.newLine();
            }

            writer.newLine();
            writer.write("FINDINGS");
            writer.newLine();
            if (data.findings().isEmpty()) {
                writer.write("No security findings.");
                writer.newLine();
            } else {
                for (Finding finding : data.findings()) {
                    writer.write(finding.id() + "  " + finding.severity() + "  " + finding.title());
                    writer.newLine();
                    writer.write("  Target  : " + finding.target().displayHost());
                    writer.newLine();
                    writer.write("  Port    : " + finding.port() + "  Service: " + finding.service());
                    writer.newLine();
                    writer.write("  Evidence: " + finding.evidence());
                    writer.newLine();
                    writer.write("  Meaning : " + finding.explanation());
                    writer.newLine();
                    writer.write("  Remediation: " + finding.remediation());
                    writer.newLine();
                    writer.newLine();
                }
            }
        }
    }

    private static String pad(String value, int width) {
        return value.length() >= width ? value : value + " ".repeat(width - value.length());
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        String single = value.replace('\n', ' ').replace('\r', ' ').trim();
        return single.length() <= max ? single : single.substring(0, max - 3) + "...";
    }
}
