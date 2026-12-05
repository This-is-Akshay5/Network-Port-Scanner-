package com.nps.reporting;

import com.nps.models.Finding;
import com.nps.models.PortState;
import com.nps.models.ScanRecord;
import com.nps.models.ScanResult;
import com.nps.storage.ScanRepository;

import java.util.List;

/** Immutable snapshot of a stored scan, shared by every exporter. */
public record ReportData(ScanRecord scan, List<ScanRepository.TargetRow> targets,
                         List<ScanResult> results, List<Finding> findings) {

    public ReportData {
        targets = List.copyOf(targets);
        results = List.copyOf(results);
        findings = List.copyOf(findings);
    }

    public static ReportData load(ScanRepository repository, long scanId,
                                   com.nps.models.ResultFilter filter) {
        ScanRecord record = repository.scan(scanId)
                .orElseThrow(() -> new com.nps.exceptions.NpsException("scan " + scanId + " not found"));
        return new ReportData(record, repository.targets(scanId),
                repository.results(scanId, filter), repository.findings(scanId, filter));
    }

    public long openCount() {
        return results.stream().filter(r -> r.state() == PortState.OPEN).count();
    }

    public long closedCount() {
        return results.stream().filter(r -> r.state() == PortState.CLOSED).count();
    }

    public long filteredCount() {
        return results.stream()
                .filter(r -> r.state() == PortState.FILTERED || r.state() == PortState.FILTERED_OR_UNKNOWN)
                .count();
    }

    public long errorCount() {
        return results.stream().filter(r -> r.state() == PortState.ERROR).count();
    }

    public String openPortsLine() {
        StringBuilder sb = new StringBuilder();
        for (ScanResult result : results) {
            if (result.state() != PortState.OPEN) {
                continue;
            }
            if (!sb.isEmpty()) {
                sb.append(", ");
            }
            sb.append(result.port()).append('/').append(result.protocol().id());
        }
        return sb.isEmpty() ? "none" : sb.toString();
    }
}
