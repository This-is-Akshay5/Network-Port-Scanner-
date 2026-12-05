package com.nps.reporting.export;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nps.models.Finding;
import com.nps.models.ScanRecord;
import com.nps.models.ScanResult;
import com.nps.reporting.ReportData;
import com.nps.storage.ScanRepository;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * JSON report. Field order is explicit and timestamps are ISO-8601 UTC, so two
 * exports of the same stored scan are byte-identical. The schema is documented
 * in docs/OUTPUT_FORMATS.md.
 */
public final class JsonExporter implements Exporter {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Override
    public String format() {
        return "json";
    }

    @Override
    public String extension() {
        return "json";
    }

    @Override
    public void write(ReportData data, Path destination) throws IOException {
        ObjectNode root = MAPPER.createObjectNode();
        root.put("schema", "nps-report-v1");
        ScanRecord scan = data.scan();
        ObjectNode scanNode = root.putObject("scan");
        scanNode.put("id", scan.id());
        scanNode.put("startedAt", scan.startedAt().toString());
        scanNode.put("finishedAt", scan.finishedAt() == null ? null : scan.finishedAt().toString());
        scanNode.put("status", scan.status().label());
        scanNode.put("scanType", scan.technique());
        scanNode.put("requestedScanType", scan.requestedTechnique());
        scanNode.put("fallbackApplied", scan.fallbackApplied());
        scanNode.put("protocol", scan.protocol());
        scanNode.put("targetSpec", scan.targetSpec());
        scanNode.put("portSpec", scan.portSpec());
        scanNode.put("totalTargets", scan.totalTargets());
        scanNode.put("totalPorts", scan.totalPorts());

        ArrayNode targets = root.putArray("targets");
        for (ScanRepository.TargetRow target : data.targets()) {
            ObjectNode node = targets.addObject();
            node.put("original", target.original());
            node.put("address", target.address());
            node.put("family", target.family());
            node.put("hostname", target.hostname());
            node.put("reverseHostname", target.reverseName());
            node.put("status", target.status());
            node.put("evidence", target.evidence());
        }

        List<ScanResult> results = new ArrayList<>(data.results());
        results.sort(Comparator.comparing((ScanResult r) -> r.target().address().getHostAddress())
                .thenComparingInt(ScanResult::port)
                .thenComparing(r -> r.protocol().id()));
        ArrayNode resultsNode = root.putArray("results");
        for (ScanResult result : results) {
            ObjectNode node = resultsNode.addObject();
            node.put("target", result.target().original());
            node.put("address", result.target().cleanAddressText());
            node.put("family", result.family().id());
            node.put("port", result.port());
            node.put("protocol", result.protocol().id());
            node.put("scanType", result.technique().id());
            node.put("state", result.state().label());
            ObjectNode service = node.putObject("service");
            service.put("name", result.service() == null ? "unknown" : result.service().name());
            service.put("product", result.service() == null ? null : result.service().product());
            service.put("version", result.service() == null ? null : result.service().version());
            service.put("banner", result.service() == null ? null : result.service().banner());
            service.put("confidence", result.service() == null
                    ? "none" : result.service().confidence().label());
            ObjectNode details = service.putObject("details");
            if (result.service() != null) {
                for (Map.Entry<String, String> entry : result.service().details().entrySet()) {
                    details.put(entry.getKey(), entry.getValue());
                }
            }
            node.put("evidence", result.evidence());
            node.put("timestamp", result.timestamp().toString());
            node.put("durationMs", result.durationMs());
            node.put("confidence", result.confidence().label());
            node.put("error", result.error());
        }

        List<Finding> findings = new ArrayList<>(data.findings());
        findings.sort(Comparator.comparing(Finding::severity).reversed().thenComparing(Finding::id));
        ArrayNode findingsNode = root.putArray("findings");
        for (Finding finding : findings) {
            ObjectNode node = findingsNode.addObject();
            node.put("id", finding.id());
            node.put("severity", finding.severity().name());
            node.put("title", finding.title());
            node.put("target", finding.target().original());
            node.put("address", finding.target().cleanAddressText());
            node.put("port", finding.port());
            node.put("service", finding.service());
            node.put("evidence", finding.evidence());
            node.put("explanation", finding.explanation());
            node.put("confidence", finding.confidence().label());
            node.put("remediation", finding.remediation());
        }

        ObjectNode summary = root.putObject("summary");
        summary.put("open", data.openCount());
        summary.put("closed", data.closedCount());
        summary.put("filtered", data.filteredCount());
        summary.put("errors", data.errorCount());
        summary.put("findings", data.findings().size());

        Files.writeString(destination,
                MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(root) + System.lineSeparator(),
                StandardCharsets.UTF_8);
    }
}
