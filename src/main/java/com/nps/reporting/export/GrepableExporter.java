package com.nps.reporting.export;

import com.nps.models.Finding;
import com.nps.models.ScanResult;
import com.nps.reporting.ReportData;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Grepable report: one {@code Host:} header per target followed by a compact
 * {@code Ports:} line in the widely used {@code port/state/proto//service//version/}
 * shape. Intended for line-oriented tooling, not exact third-party parity.
 */
public final class GrepableExporter implements Exporter {

    @Override
    public String format() {
        return "grepable";
    }

    @Override
    public String extension() {
        return "gnmap";
    }

    @Override
    public void write(ReportData data, Path destination) throws IOException {
        try (Writer out = Files.newBufferedWriter(destination, StandardCharsets.UTF_8);
             BufferedWriter writer = new BufferedWriter(out)) {
            writer.write("# NPS " + com.nps.cli.HelpText.VERSION
                    + " grepable report for scan #" + data.scan().id());
            writer.newLine();

            List<ScanResult> results = new ArrayList<>(data.results());
            results.sort(Comparator.comparing((ScanResult r) -> r.target().address().getHostAddress())
                    .thenComparingInt(ScanResult::port));
            String currentTarget = null;
            StringBuilder ports = new StringBuilder();
            for (ScanResult result : results) {
                String target = result.target().cleanAddressText();
                if (currentTarget != null && !currentTarget.equals(target)) {
                    writeHost(writer, currentTarget, ports.toString());
                    ports.setLength(0);
                }
                currentTarget = target;
                if (!ports.isEmpty()) {
                    ports.append(", ");
                }
                String service = result.service() == null ? "" : result.service().name();
                String version = "";
                if (result.service() != null) {
                    String product = result.service().product();
                    String number = result.service().version();
                    if (product != null && !product.isBlank()) {
                        version = product;
                    }
                    if (number != null && !number.isBlank()) {
                        version = version.isEmpty() ? number : version + " " + number;
                    }
                }
                ports.append(result.port()).append('/').append(result.state().label()).append('/')
                        .append(result.protocol().id()).append("//").append(service)
                        .append("//").append(version).append('/');
            }
            if (currentTarget != null) {
                writeHost(writer, currentTarget, ports.toString());
            }

            if (!data.findings().isEmpty()) {
                writer.write("# Findings");
                writer.newLine();
                for (Finding finding : data.findings()) {
                    writer.write("# " + finding.severity() + " " + finding.id() + " "
                            + finding.target().cleanAddressText() + ":" + finding.port()
                            + " " + finding.title());
                    writer.newLine();
                }
            }
        }
    }

    private static void writeHost(BufferedWriter writer, String address, String ports) throws IOException {
        writer.write("Host: " + address + "\tPorts: " + ports);
        writer.newLine();
    }
}
