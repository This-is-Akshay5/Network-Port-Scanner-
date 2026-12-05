package com.nps.reporting;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nps.exceptions.NpsException;
import com.nps.models.Confidence;
import com.nps.models.Finding;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ResultFilter;
import com.nps.models.ScanRecord;
import com.nps.models.ScanResult;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
import com.nps.models.Severity;
import com.nps.models.ServiceInfo;
import com.nps.models.Target;
import com.nps.reporting.export.ExportManager;
import com.nps.reporting.export.SecureXml;
import com.nps.storage.ScanRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.w3c.dom.Document;

import javax.xml.parsers.DocumentBuilderFactory;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportingTest {

    @TempDir
    Path temp;

    private ReportData data;
    private ExportManager manager;
    private ScanRecord scan;

    @BeforeEach
    void setUp() throws Exception {
        Target target = Target.of(InetAddress.getByName("192.168.1.10"));
        scan = new ScanRecord(7, Instant.parse("2026-12-02T10:00:00Z"),
                Instant.parse("2026-12-02T10:00:05Z"), ScanStatus.COMPLETED, "tcp-connect", "tcp",
                "192.168.1.10", "22,80", 1, 2, 1, 1, 0, 0, "{}");
        ScanResult open = new ScanResult(target, 22, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                PortState.OPEN, new ServiceInfo("ssh", "OpenSSH", "9.6", "SSH-2.0-OpenSSH_9.6",
                Confidence.HIGH, Map.of("server", "OpenSSH")), "banner, with \"quotes\" & <tags>",
                Instant.parse("2026-12-02T10:00:02Z"), 4, Confidence.HIGH, null);
        ScanResult closed = new ScanResult(target, 80, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                PortState.CLOSED, ServiceInfo.UNKNOWN, "connection refused",
                Instant.parse("2026-12-02T10:00:03Z"), 2, Confidence.HIGH, null);
        Finding finding = new Finding("NPS-004/192.168.1.10:22", Severity.HIGH,
                "Database service exposed", target, 22, "ssh", "port 22/tcp open",
                "explanation, with comma", Confidence.HIGH, "remediation & hardening");
        data = new ReportData(scan,
                List.of(new ScanRepository.TargetRow("192.168.1.10", "192.168.1.10", "IPV4",
                        null, "scanned", "discovery disabled")),
                List.of(open, closed), List.of(finding));
        manager = new ExportManager();
    }

    private ReportData dataWith(String banner, String evidence) throws Exception {
        Target target = Target.of(InetAddress.getByName("192.168.1.10"));
        ScanResult result = new ScanResult(target, 22, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                PortState.OPEN, new ServiceInfo("ssh", "OpenSSH", "9.6", banner, Confidence.HIGH,
                Map.of("server", banner)), evidence, Instant.parse("2026-12-02T10:00:02Z"), 4,
                Confidence.HIGH, null);
        return new ReportData(scan, List.of(new ScanRepository.TargetRow("192.168.1.10",
                "192.168.1.10", "IPV4", null, "scanned", "discovery disabled")),
                List.of(result), List.of());
    }

    @Test
    void csvNeutralisesSpreadsheetFormulaInjection() throws Exception {
        ReportData injected = dataWith("=HYPERLINK(\"http://evil.example\")",
                "+cmd|' /C calc'!A0");
        Path path = manager.export(injected, "csv", temp, null, false);
        List<String> lines = Files.readAllLines(path);
        assertTrue(lines.stream().anyMatch(line -> line.contains("'=HYPERLINK")), lines.toString());
        assertTrue(lines.stream().anyMatch(line -> line.contains("'+cmd")), lines.toString());
        assertTrue(lines.stream().skip(1).noneMatch(line -> line.contains(",=")),
                "no data cell may start a formula: " + lines);
    }

    @Test
    void xmlReportParsesWithExternalEntitiesDisabled() throws Exception {
        Path path = manager.export(data, "xml", temp, temp.resolve("scan.xml").toString(), true);
        Document document = SecureXml.parse(path);
        assertEquals("nps-report", document.getDocumentElement().getTagName());
        assertFalse(Files.readString(path).contains("<!DOCTYPE"), "NPS must not emit a DOCTYPE");

        Path hostile = temp.resolve("hostile.xml");
        Files.writeString(hostile, """
                <?xml version="1.0"?>
                <!DOCTYPE report [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
                <report>&xxe;</report>
                """);
        assertThrows(org.xml.sax.SAXException.class, () -> SecureXml.parse(hostile),
                "a DOCTYPE that defines external entities must be refused");
    }

    @Test
    void reportFilesAreOwnerOnlyOnPosixSystems() throws Exception {
        Path path = manager.export(data, "json", temp, temp.resolve("scan.json").toString(), true);
        if (System.getProperty("os.name", "").toLowerCase().contains("win")) {
            return; // Windows inherits user-only access from the application directory.
        }
        assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(
                Files.getPosixFilePermissions(path)));
    }

    @Test
    void emptyAndUnicodeReportsExportSafely() throws Exception {
        ReportData empty = new ReportData(scan, List.of(), List.of(), List.of());
        for (String format : List.of("txt", "csv", "json", "xml", "grepable")) {
            Path path = manager.export(empty, format, temp, null, false);
            assertTrue(Files.size(path) > 0, format);
        }
        ReportData unicode = dataWith("SSH-2.0-Ünïcode \u001b[31m\nmultiline", "évidence, \"quoted\"");
        Path json = manager.export(unicode, "json", temp,
                temp.resolve("unicode.json").toString(), false);
        JsonNode root = new ObjectMapper().readTree(Files.readString(json));
        assertEquals(1, root.get("results").size());
        SecureXml.parse(manager.export(unicode, "xml", temp,
                temp.resolve("unicode.xml").toString(), false));
    }

    @Test
    void exportsAllFormats() throws Exception {
        for (String format : List.of("txt", "csv", "json", "xml", "grepable")) {
            Path path = manager.export(data, format, temp, temp.resolve("scan." + format).toString()
                    .replace(format, format == "grepable" ? "gnmap" : format), true);
            assertTrue(Files.isRegularFile(path), format);
            assertTrue(Files.size(path) > 0, format);
        }
    }

    @Test
    void jsonReportParsesAndEscapes() throws Exception {
        Path path = manager.export(data, "json", temp, null, false);
        JsonNode root = new ObjectMapper().readTree(Files.readString(path));
        assertEquals("nps-report-v1", root.get("schema").asText());
        assertEquals(7, root.get("scan").get("id").asInt());
        assertEquals("ssh", root.get("results").get(0).get("service").get("name").asText());
        assertEquals("OpenSSH", root.get("results").get(0).get("service").get("product").asText());
        assertEquals("banner, with \"quotes\" & <tags>",
                root.get("results").get(0).get("evidence").asText());
        assertEquals(1, root.get("findings").size());
        assertEquals("HIGH", root.get("findings").get(0).get("severity").asText());
        assertEquals(1, root.get("summary").get("open").asInt());
    }

    @Test
    void xmlReportIsWellFormed() throws Exception {
        Path path = manager.export(data, "xml", temp, null, false);
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Document document = factory.newDocumentBuilder().parse(path.toFile());
        assertEquals("nps-report", document.getDocumentElement().getNodeName());
        assertTrue(Files.readString(path).contains("&amp;"));
    }

    @Test
    void csvReportHasStableHeaderAndEscapes() throws Exception {
        Path path = manager.export(data, "csv", temp, null, false);
        List<String> lines = Files.readAllLines(path);
        assertTrue(lines.get(0).startsWith("record_type,scan_id,target"));
        assertTrue(lines.get(1).contains("OpenSSH 9.6"));
        assertTrue(lines.get(1).contains("\"banner, with \"\"quotes\"\" & <tags>\""));
        assertTrue(lines.stream().anyMatch(line -> line.startsWith("finding,")));
        assertEquals(4, lines.size());
    }

    @Test
    void txtAndGrepableReportsContainExpectedShape() throws Exception {
        Path txt = manager.export(data, "txt", temp, null, false);
        String text = Files.readString(txt);
        assertTrue(text.contains("NPS - NETWORK PORT SCANNER"));
        assertTrue(text.contains("Report for scan #7"));
        assertTrue(text.contains("22/tcp"));
        assertTrue(text.contains("FINDINGS"));
        assertTrue(text.contains("NPS-004/192.168.1.10:22"));

        Path gnmap = manager.export(data, "grepable", temp, null, false);
        String grep = Files.readString(gnmap);
        assertTrue(grep.contains("Host: 192.168.1.10"));
        assertTrue(grep.contains("22/open/tcp//ssh//OpenSSH 9.6/"));
        assertTrue(grep.contains("# Findings"));
    }

    @Test
    void refusesSilentOverwrite() throws Exception {
        Path path = manager.export(data, "json", temp, null, false);
        assertThrows(NpsException.class, () -> manager.export(data, "json", temp,
                path.toString(), false));
        Path replaced = manager.export(data, "json", temp, path.toString(), true);
        assertEquals(path, replaced);
    }

    @Test
    void rejectsUnknownFormat() {
        assertThrows(NpsException.class, () -> manager.export(data, "yaml", temp, null, false));
    }

    @Test
    void rejectsMissingOutputDirectory() {
        Path missing = temp.resolve("does-not-exist").resolve("scan.json");
        assertThrows(NpsException.class, () -> manager.export(data, "json", temp,
                missing.toString(), false));
    }

    @Test
    void jsonExportIsDeterministic() throws Exception {
        Path first = manager.export(data, "json", temp, temp.resolve("first.json").toString(), true);
        Path second = manager.export(data, "json", temp, temp.resolve("second.json").toString(), true);
        String left = Files.readString(first);
        String right = Files.readString(second);
        if (!left.equals(right)) {
            int index = 0;
            int limit = Math.min(left.length(), right.length());
            while (index < limit && left.charAt(index) == right.charAt(index)) {
                index++;
            }
            int from = Math.max(0, index - 60);
            throw new AssertionError("JSON differs at " + index + "\nA: "
                    + left.substring(from, Math.min(left.length(), index + 80)) + "\nB: "
                    + right.substring(from, Math.min(right.length(), index + 80)));
        }
        Path generated = manager.export(data, "json", temp, null, false);
        assertTrue(generated.getFileName().toString().startsWith("nps-scan-7-"));
        assertEquals(left, Files.readString(generated));
    }

    @Test
    void refusesSymlinkDestination() throws Exception {
        Path target = temp.resolve("real.json");
        Files.writeString(target, "{}");
        Path link = temp.resolve("link.json");
        try {
            Files.createSymbolicLink(link, target);
        } catch (UnsupportedOperationException | java.io.IOException e) {
            return; // platform does not allow symlinks in this test
        }
        assertThrows(NpsException.class, () -> manager.export(data, "json", temp,
                link.toString(), true));
        assertEquals("{}", Files.readString(target));
    }

    @Test
    void filterIsAppliedToResultsAndFindings() {
        ResultFilter openOnly = ResultFilter.all().withStates(java.util.Set.of(PortState.OPEN));
        ResultFilter closedOnly = ResultFilter.all().withStates(java.util.Set.of(PortState.CLOSED));
        ResultFilter highOnly = ResultFilter.all().withMinSeverity(Severity.HIGH);
        ResultFilter criticalOnly = ResultFilter.all().withMinSeverity(Severity.CRITICAL);
        assertEquals(1, data.results().stream().filter(openOnly::matches).count());
        assertEquals(1, data.results().stream().filter(closedOnly::matches).count());
        assertEquals(1, data.findings().stream().filter(highOnly::matches).count());
        assertEquals(0, data.findings().stream().filter(criticalOnly::matches).count());
        assertFalse(ResultFilter.all().withHost("192.168.1").isNoop());
        assertEquals("192.168.1.10", data.results().get(0).target().cleanAddressText());
    }
}
