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
import java.util.Map;

/**
 * XML report. Output is generated with explicit escaping (never string
 * concatenation of raw scan data) so reports are always well-formed.
 */
public final class XmlExporter implements Exporter {

    @Override
    public String format() {
        return "xml";
    }

    @Override
    public String extension() {
        return "xml";
    }

    @Override
    public void write(ReportData data, Path destination) throws IOException {
        try (Writer out = Files.newBufferedWriter(destination, StandardCharsets.UTF_8);
             BufferedWriter writer = new BufferedWriter(out)) {
            ScanRecord scan = data.scan();
            writer.write("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
            writer.newLine();
            writer.write("<nps-report schema=\"nps-report-v1\">");
            writer.newLine();
            writer.write("  <scan id=\"" + scan.id() + "\" status=\"" + escape(scan.status().label())
                    + "\" scanType=\"" + escape(scan.technique()) + "\" requestedScanType=\""
                    + escape(scan.requestedTechnique()) + "\" fallbackApplied=\""
                    + scan.fallbackApplied() + "\" protocol=\"" + escape(scan.protocol())
                    + "\">");
            writer.newLine();
            element(writer, 4, "targetSpec", scan.targetSpec());
            element(writer, 4, "portSpec", scan.portSpec());
            element(writer, 4, "startedAt", scan.startedAt().toString());
            element(writer, 4, "finishedAt", scan.finishedAt() == null ? "" : scan.finishedAt().toString());
            writer.write("  </scan>");
            writer.newLine();

            writer.write("  <targets>");
            writer.newLine();
            for (ScanRepository.TargetRow target : data.targets()) {
                writer.write("    <target original=\"" + escape(target.original()) + "\" address=\""
                        + escape(target.address()) + "\" family=\"" + escape(target.family())
                        + "\">");
                writer.newLine();
                element(writer, 6, "hostname", target.hostname());
                element(writer, 6, "reverseHostname", target.reverseName());
                element(writer, 6, "status", target.status());
                element(writer, 6, "evidence", target.evidence());
                writer.write("    </target>");
                writer.newLine();
            }
            writer.write("  </targets>");
            writer.newLine();

            List<ScanResult> results = new ArrayList<>(data.results());
            results.sort(Comparator.comparing((ScanResult r) -> r.target().address().getHostAddress())
                    .thenComparingInt(ScanResult::port)
                    .thenComparing(r -> r.protocol().id()));
            writer.write("  <results>");
            writer.newLine();
            for (ScanResult result : results) {
                writer.write("    <result target=\"" + escape(result.target().original())
                        + "\" address=\"" + escape(result.target().cleanAddressText())
                        + "\" family=\"" + result.family().id() + "\" port=\"" + result.port()
                        + "\" protocol=\"" + result.protocol().id() + "\" scanType=\""
                        + result.technique().id() + "\" state=\"" + escape(result.state().label())
                        + "\" confidence=\"" + result.confidence().label() + "\">");
                writer.newLine();
                writer.write("      <service name=\""
                        + escape(result.service() == null ? "unknown" : result.service().name())
                        + "\" product=\"" + escape(result.service() == null
                        ? "" : result.service().product()) + "\" version=\""
                        + escape(result.service() == null ? "" : result.service().version())
                        + "\">");
                writer.newLine();
                if (result.service() != null) {
                    for (Map.Entry<String, String> entry : result.service().details().entrySet()) {
                        writer.write("        <detail name=\"" + escape(entry.getKey()) + "\" value=\""
                                + escape(entry.getValue()) + "\"/>");
                        writer.newLine();
                    }
                }
                writer.write("      </service>");
                writer.newLine();
                element(writer, 6, "evidence", result.evidence());
                element(writer, 6, "timestamp", result.timestamp().toString());
                element(writer, 6, "durationMs", Long.toString(result.durationMs()));
                element(writer, 6, "error", result.error());
                writer.write("    </result>");
                writer.newLine();
            }
            writer.write("  </results>");
            writer.newLine();

            List<Finding> findings = new ArrayList<>(data.findings());
            findings.sort(Comparator.comparing(Finding::severity).reversed().thenComparing(Finding::id));
            writer.write("  <findings>");
            writer.newLine();
            for (Finding finding : findings) {
                writer.write("    <finding id=\"" + escape(finding.id()) + "\" severity=\""
                        + finding.severity().name() + "\" confidence=\""
                        + finding.confidence().label() + "\" port=\"" + finding.port() + "\">");
                writer.newLine();
                element(writer, 6, "title", finding.title());
                element(writer, 6, "address", finding.target().cleanAddressText());
                element(writer, 6, "service", finding.service());
                element(writer, 6, "evidence", finding.evidence());
                element(writer, 6, "explanation", finding.explanation());
                element(writer, 6, "remediation", finding.remediation());
                writer.write("    </finding>");
                writer.newLine();
            }
            writer.write("  </findings>");
            writer.newLine();
            writer.write("</nps-report>");
            writer.newLine();
        }
    }

    private static void element(BufferedWriter writer, int indent, String name, String value) throws IOException {
        writer.write(" ".repeat(indent) + "<" + name + ">" + escape(value == null ? "" : value)
                + "</" + name + ">");
        writer.newLine();
    }

    /** Escapes the five XML predefined entities plus invalid control characters. */
    static String escape(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&apos;");
                default -> {
                    if (c == '\t' || c == '\n' || c == '\r' || c >= 0x20) {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }
}
