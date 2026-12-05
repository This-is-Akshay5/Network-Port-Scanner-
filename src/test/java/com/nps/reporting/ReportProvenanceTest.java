package com.nps.reporting;

import com.nps.models.ScanRecord;
import com.nps.models.ScanStatus;
import com.nps.reporting.export.ExportManager;
import com.nps.storage.ScanRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Reports must show a raw-to-connect fallback and reverse names without conflation. */
class ReportProvenanceTest {

    @TempDir
    Path temp;

    private static ReportData data() {
        ScanRecord scan = new ScanRecord(9, Instant.parse("2026-12-05T10:00:00Z"),
                Instant.parse("2026-12-05T10:00:04Z"), ScanStatus.COMPLETED, "tcp-connect", "tcp",
                "192.0.2.50", "22", 1, 1, 1, 0, 0, 0, "{}", "syn");
        return new ReportData(scan,
                List.of(new ScanRepository.TargetRow("192.0.2.50", "192.0.2.50", "IPV4", null,
                        "ptr.example.test", "scanned", "discovery disabled")),
                List.of(), List.of());
    }

    @Test
    void jsonKeepsRequestedAndActualTechniqueSeparate() throws Exception {
        Path path = new ExportManager().export(data(), "json", temp,
                temp.resolve("report.json").toString(), true);
        String text = Files.readString(path);
        assertTrue(text.contains("\"scanType\" : \"tcp-connect\""), text);
        assertTrue(text.contains("\"requestedScanType\" : \"syn\""), text);
        assertTrue(text.contains("\"fallbackApplied\" : true"), text);
        assertTrue(text.contains("\"reverseHostname\" : \"ptr.example.test\""), text);
    }

    @Test
    void xmlKeepsRequestedAndActualTechniqueSeparate() throws Exception {
        Path path = new ExportManager().export(data(), "xml", temp,
                temp.resolve("report.xml").toString(), true);
        String text = Files.readString(path);
        assertTrue(text.contains("scanType=\"tcp-connect\""), text);
        assertTrue(text.contains("requestedScanType=\"syn\""), text);
        assertTrue(text.contains("<reverseHostname>ptr.example.test</reverseHostname>"), text);
    }

    @Test
    void txtShowsTheFallbackAndReverseName() throws Exception {
        Path path = new ExportManager().export(data(), "txt", temp,
                temp.resolve("report.txt").toString(), true);
        String text = Files.readString(path);
        assertTrue(text.contains("Scan type"), text);
        assertTrue(text.contains("tcp-connect"), text);
        assertTrue(text.contains("Requested type"), text);
        assertTrue(text.contains("Reverse name"), text);
    }

    @Test
    void csvSchemaStaysStable() throws Exception {
        Path path = new ExportManager().export(data(), "csv", temp,
                temp.resolve("report.csv").toString(), true);
        String header = Files.readAllLines(path).get(0);
        assertTrue(header.startsWith("record_type,scan_id,target"), header);
        assertFalse(header.contains("reverse"), "the documented CSV schema stays stable");
    }
}
