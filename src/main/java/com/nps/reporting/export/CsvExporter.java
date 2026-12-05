package com.nps.reporting.export;

import com.nps.models.Finding;
import com.nps.models.ScanRecord;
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
 * CSV report. Result and finding rows share one schema, distinguished by
 * {@code record_type}; the column order is documented in docs/OUTPUT_FORMATS.md
 * and is stable across releases.
 */
public final class CsvExporter implements Exporter {

    private static final String[] COLUMNS = {
            "record_type", "scan_id", "target", "resolved_address", "family", "scan_type",
            "protocol", "port", "state", "service", "version", "banner", "evidence",
            "timestamp", "duration_ms", "confidence", "error", "finding_id", "severity",
            "title", "explanation", "remediation"
    };

    @Override
    public String format() {
        return "csv";
    }

    @Override
    public String extension() {
        return "csv";
    }

    @Override
    public void write(ReportData data, Path destination) throws IOException {
        ScanRecord scan = data.scan();
        try (Writer out = Files.newBufferedWriter(destination, StandardCharsets.UTF_8);
             BufferedWriter writer = new BufferedWriter(out)) {
            writer.write(String.join(",", COLUMNS));
            writer.newLine();

            List<ScanResult> results = new ArrayList<>(data.results());
            results.sort(Comparator.comparing((ScanResult r) -> r.target().address().getHostAddress())
                    .thenComparingInt(ScanResult::port)
                    .thenComparing(r -> r.protocol().id()));
            for (ScanResult result : results) {
                List<String> row = new ArrayList<>();
                row.add("result");
                row.add(Long.toString(scan.id()));
                row.add(result.target().original());
                row.add(result.target().cleanAddressText());
                row.add(result.family().id());
                row.add(result.technique().id());
                row.add(result.protocol().id());
                row.add(Integer.toString(result.port()));
                row.add(result.state().label());
                row.add(result.service() == null ? "unknown" : result.service().name());
                row.add(result.service() == null ? "" : result.service().describe());
                row.add(result.service() == null ? "" : result.service().banner());
                row.add(result.evidence());
                row.add(result.timestamp().toString());
                row.add(Long.toString(result.durationMs()));
                row.add(result.confidence().label());
                row.add(result.error());
                for (int i = 0; i < 4; i++) {
                    row.add("");
                }
                writer.write(join(row));
                writer.newLine();
            }

            List<Finding> findings = new ArrayList<>(data.findings());
            findings.sort(Comparator.comparing(Finding::severity).reversed()
                    .thenComparing(Finding::id));
            for (Finding finding : findings) {
                List<String> row = new ArrayList<>();
                row.add("finding");
                row.add(Long.toString(scan.id()));
                row.add(finding.target().original());
                row.add(finding.target().cleanAddressText());
                row.add(finding.family().id());
                row.add("");
                row.add(scan.protocol());
                row.add(Integer.toString(finding.port()));
                row.add("");
                row.add(finding.service());
                row.add("");
                row.add("");
                row.add(finding.evidence());
                row.add("");
                row.add("");
                row.add(finding.confidence().label());
                row.add("");
                row.add(finding.id());
                row.add(finding.severity().name());
                row.add(finding.title());
                row.add(finding.explanation());
                row.add(finding.remediation());
                writer.write(join(row));
                writer.newLine();
            }
        }
    }

    private static String join(List<String> fields) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < fields.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(escape(fields.get(i)));
        }
        return sb.toString();
    }

    /**
     * Escapes one CSV cell and neutralises spreadsheet formula injection.
     *
     * <p>Values beginning with {@code =}, {@code +}, {@code -}, {@code @}, tab or
     * carriage return are prefixed with an apostrophe so a spreadsheet application
     * treats them as text instead of executing them as formulas.
     */
    static String escape(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        // Spreadsheets trim leading whitespace and control characters before
        // deciding whether a cell is a formula, so check the first character
        // after that prefix too. Genuine negative numbers stay numeric.
        int first = 0;
        while (first < value.length() && value.charAt(first) <= ' ') {
            first++;
        }
        if (first < value.length() && isFormulaPrefix(value.charAt(first))
                && !isNumber(value)) {
            value = "'" + value;
        }
        boolean quote = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ',' || c == '"' || c == '\r' || c == '\n') {
                quote = true;
                break;
            }
        }
        if (!quote) {
            return value;
        }
        return '"' + value.replace("\"", "\"\"") + '"';
    }

    private static boolean isFormulaPrefix(char c) {
        return c == '=' || c == '+' || c == '-' || c == '@' || c == '\t' || c == '\r';
    }

    /** Decimal or scientific numbers are legitimate cells, not formulas. */
    private static boolean isNumber(String value) {
        return value.matches("-?\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?");
    }
}
