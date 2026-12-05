package com.nps.storage;

import com.nps.models.Confidence;
import com.nps.models.Finding;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ResultFilter;
import com.nps.models.ScanOptions;
import com.nps.models.ScanRecord;
import com.nps.models.ScanRequest;
import com.nps.models.ScanResult;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
import com.nps.models.Severity;
import com.nps.models.ServiceInfo;
import com.nps.models.Target;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StorageTest {

    @TempDir
    Path temp;

    private Database database;
    private ScanRepository repository;
    private Target target;
    private ScanRequest request;

    @BeforeEach
    void setUp() throws Exception {
        database = new Database(temp.resolve("nps.db"));
        database.migrate();
        repository = new ScanRepository(database);
        target = Target.of(InetAddress.getByName("127.0.0.1"));
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(250)
                .threads(4)
                .rateLimit(0)
                .serviceDetection(true)
                .filter(ResultFilter.all().withOpenOnly(true))
                .build();
        request = new ScanRequest(List.of(target), List.of(22, 80, 443), options,
                "127.0.0.1", "22,80,443");
    }

    @AfterEach
    void tearDown() {
        repository.close();
        database.close();
    }

    private ScanResult result(int port, PortState state) {
        ServiceInfo service = state == PortState.OPEN
                ? new ServiceInfo("ssh", "OpenSSH", "9.6", "banner", Confidence.HIGH,
                Map.of("server", "OpenSSH"))
                : ServiceInfo.UNKNOWN;
        return new ScanResult(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT, state,
                service, "test evidence", Instant.now(), 3, Confidence.HIGH, null);
    }

    @Test
    void recordsAndReadsBackScan() {
        ScanLease lease = repository.open(request);
        long id = lease.scanId();
        lease.recordTarget(target, "scanned", "discovery disabled");
        lease.accept(result(22, PortState.OPEN));
        lease.accept(result(80, PortState.CLOSED));
        lease.flush();
        lease.finish(ScanStatus.COMPLETED, 1, 1, 0, 0, Instant.now());

        List<ScanRecord> history = repository.history(10);
        assertEquals(1, history.size());
        ScanRecord record = history.get(0);
        assertEquals(id, record.id());
        assertEquals(ScanStatus.COMPLETED, record.status());
        assertEquals(3, record.totalPorts());
        assertEquals(1, record.openPorts());
        assertEquals("127.0.0.1", record.targetSpec());
        assertNotNull(record.finishedAt());
        assertTrue(record.durationText().endsWith("s"));

        assertEquals(2, repository.results(id, ResultFilter.all()).size());
        assertEquals(1, repository.results(id, ResultFilter.all().withStates(
                java.util.Set.of(PortState.OPEN))).size());
        assertEquals(List.of(22), repository.completedPorts(id, "127.0.0.1").stream().sorted()
                .limit(1).toList());
        assertEquals(2, repository.completedPorts(id, "127.0.0.1").size());
        assertEquals(2, repository.count(id));
    }

    @Test
    void duplicateResultsAreReplacedNotDuplicated() {
        ScanLease lease = repository.open(request);
        long id = lease.scanId();
        lease.accept(result(22, PortState.OPEN));
        lease.accept(result(22, PortState.OPEN));
        lease.accept(result(22, PortState.CLOSED));
        lease.flush();
        lease.finish(ScanStatus.COMPLETED, 0, 1, 0, 0, Instant.now());
        List<ScanResult> results = repository.results(id, ResultFilter.all());
        assertEquals(1, results.size());
        assertEquals(PortState.CLOSED, results.get(0).state());
    }

    @Test
    void storesFindings() {
        ScanLease lease = repository.open(request);
        long id = lease.scanId();
        lease.acceptFinding(new Finding("NPS-001/127.0.0.1:23", Severity.HIGH, "Telnet",
                target, 23, "telnet", "port 23 open", "explanation", Confidence.HIGH,
                "remediation"));
        lease.flush();
        List<Finding> findings = repository.findings(id, ResultFilter.all());
        assertEquals(1, findings.size(), "stored for scan " + id + ": " + findings);
        assertEquals(Severity.HIGH, findings.get(0).severity());
        assertEquals(0, repository.findings(id, ResultFilter.all()
                .withMinSeverity(Severity.CRITICAL)).size());
        assertEquals(1, repository.findings(id, ResultFilter.all()
                .withMinSeverity(Severity.MEDIUM)).size());
    }

    @Test
    void persistedRequestRoundTripsOptionsPortsAndFilter() {
        ScanLease lease = repository.open(request);
        long id = lease.scanId();
        ScanRepository.PersistedRequest persisted = repository.persistedRequest(id).orElseThrow();
        assertEquals(List.of(22, 80, 443), persisted.ports());
        assertEquals("tcp-connect", persisted.options().get("scanType"));
        assertEquals(Boolean.TRUE, persisted.options().get("serviceDetection"));
        ScanOptions rebuilt = ScanOptions.fromMap(persisted.options());
        assertEquals(ScanTechnique.TCP_CONNECT, rebuilt.technique());
        assertEquals(250, rebuilt.timeoutMs());
        assertEquals(4, rebuilt.threads());
        assertTrue(rebuilt.serviceDetection());
        assertFalse(rebuilt.filter().isNoop());
        assertTrue(rebuilt.filter().openOnly());
        assertEquals(1, persisted.record().totalTargets());
    }

    @Test
    void comparesScansAndDetectsOpenChange() {
        long first;
        try (ScanLease lease = repository.open(request)) {
            first = lease.scanId();
            lease.accept(result(22, PortState.CLOSED));
            lease.accept(result(80, PortState.CLOSED));
            lease.finish(ScanStatus.COMPLETED, 0, 2, 0, 0, Instant.now());
        }

        long second;
        try (ScanLease lease = repository.open(request)) {
            second = lease.scanId();
            lease.accept(result(22, PortState.OPEN));
            lease.accept(result(80, PortState.CLOSED));
            lease.finish(ScanStatus.COMPLETED, 1, 1, 0, 0, Instant.now());
        }

        ScanComparison comparison = repository.compare(first, second);
        assertEquals(1, comparison.newlyOpen().size());
        assertTrue(comparison.newlyOpen().get(0).startsWith("127.0.0.1:22"));
        assertTrue(comparison.noLongerOpen().isEmpty());
        assertFalse(comparison.identical());
        assertTrue(comparison.summary().contains("newly open"));
    }

    @Test
    void deletingScanCascades() {
        long id;
        try (ScanLease lease = repository.open(request)) {
            id = lease.scanId();
            lease.accept(result(22, PortState.OPEN));
            lease.finish(ScanStatus.COMPLETED, 1, 0, 0, 0, Instant.now());
        }
        assertTrue(repository.delete(id));
        assertFalse(repository.scan(id).isPresent());
        assertEquals(0, repository.results(id, ResultFilter.all()).size());
        assertFalse(repository.delete(id));
    }

    @Test
    void integrityCheckAndSchemaMigrationAreIdempotent() {
        assertTrue(repository.integrityCheck());
        database.migrate();
        assertTrue(repository.integrityCheck());
        assertEquals("wal", database.journalMode());
    }

    @Test
    void refusesConcurrentScansInOneProcess() {
        try (ScanLease first = repository.open(request)) {
            assertTrue(repository.scanActive());
            com.nps.exceptions.StorageException error = org.junit.jupiter.api.Assertions.assertThrows(
                    com.nps.exceptions.StorageException.class, () -> repository.open(request));
            assertTrue(error.getMessage().contains("already running"));
        }
        assertFalse(repository.scanActive());
        try (ScanLease second = repository.open(request)) {
            assertTrue(repository.scanActive());
        }
        assertFalse(repository.scanActive());
    }

    @Test
    void targetsAreStoredWithFamilyAndStatus() throws Exception {
        ScanLease lease = repository.open(request);
        long id = lease.scanId();
        lease.recordTarget(target, "scanned", "probe");
        List<ScanRepository.TargetRow> targets = repository.targets(id);
        assertEquals(1, targets.size());
        assertEquals("IPV4", targets.get(0).family());
        assertEquals("scanned", targets.get(0).status());
        assertEquals(target.address(), targets.get(0).toTarget().address());
    }
}
