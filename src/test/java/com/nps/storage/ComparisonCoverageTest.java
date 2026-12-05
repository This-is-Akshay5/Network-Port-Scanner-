package com.nps.storage;

import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ResultFilter;
import com.nps.models.ScanOptions;
import com.nps.models.ScanRequest;
import com.nps.models.ScanResult;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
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
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Coverage-aware comparison: missing ports are observed/not observed, never CLOSED. */
class ComparisonCoverageTest {

    @TempDir
    Path temp;

    private Database database;
    private ScanRepository repository;
    private Target target;

    @BeforeEach
    void setUp() throws Exception {
        database = new Database(temp.resolve("nps.db"));
        database.migrate();
        repository = new ScanRepository(database);
        target = Target.of(InetAddress.getByName("127.0.0.1"));
    }

    @AfterEach
    void tearDown() {
        repository.close();
        database.close();
    }

    private long scan(ScanTechnique technique, List<Integer> ports, ScanStatus status,
                      Map<Integer, PortState> states) {
        ScanOptions options = ScanOptions.builder()
                .technique(technique)
                .timeoutMs(250)
                .threads(2)
                .rateLimit(0)
                .build();
        ScanRequest request = new ScanRequest(List.of(target), ports, options, "127.0.0.1",
                ports.toString());
        try (ScanLease lease = repository.open(request)) {
            long id = lease.scanId();
            for (Map.Entry<Integer, PortState> entry : states.entrySet()) {
                lease.accept(result(technique, entry.getKey(), entry.getValue()));
            }
            lease.finish(status, 1, 1, 0, 0, Instant.now());
            return id;
        }
    }

    private ScanResult result(ScanTechnique technique, int port, PortState state) {
        ServiceInfo service = state == PortState.OPEN
                ? new ServiceInfo("http", null, null, "banner", Confidence.LOW, Map.of())
                : ServiceInfo.UNKNOWN;
        return new ScanResult(target, port, Protocol.TCP, technique, state, service,
                "test evidence", Instant.now(), 1, Confidence.HIGH, null);
    }

    private static boolean containsPort(List<String> lines, int port) {
        return lines.stream().anyMatch(line -> line.contains(":" + port + "/"));
    }

    @Test
    void portMissingFromFirstScanIsNewlyObservedAndOpen() {
        long first = scan(ScanTechnique.TCP_CONNECT, List.of(22),
                ScanStatus.COMPLETED, Map.of(22, PortState.CLOSED));
        long second = scan(ScanTechnique.TCP_CONNECT, List.of(8080),
                ScanStatus.COMPLETED, Map.of(8080, PortState.OPEN));

        ScanComparison comparison = repository.compare(first, second);
        assertTrue(containsPort(comparison.newlyObserved(), 8080),
                "port only scanned by the second scan must be newly observed: " + comparison);
        assertFalse(containsPort(comparison.newlyOpen(), 8080));
        assertFalse(containsPort(comparison.noLongerOpen(), 8080));
        assertFalse(comparison.identical());
        assertTrue(comparison.newlyObserved().get(0).contains("OPEN"));
    }

    @Test
    void portMissingFromSecondScanIsNoLongerObservedNotClosed() {
        long first = scan(ScanTechnique.TCP_CONNECT, List.of(8080),
                ScanStatus.COMPLETED, Map.of(8080, PortState.OPEN));
        long second = scan(ScanTechnique.TCP_CONNECT, List.of(22),
                ScanStatus.COMPLETED, Map.of(22, PortState.CLOSED));

        ScanComparison comparison = repository.compare(first, second);
        assertTrue(containsPort(comparison.noLongerObserved(), 8080),
                "a port the second scan did not examine is no longer observed: " + comparison);
        assertFalse(containsPort(comparison.noLongerOpen(), 8080));
        assertFalse(comparison.noLongerObserved().get(0).contains("-> CLOSED"));
        assertTrue(comparison.noLongerObserved().get(0).contains("not treated as closed"));
    }

    @Test
    void closedToOpenAcrossFullyScannedPortIsNewlyOpen() {
        long first = scan(ScanTechnique.TCP_CONNECT, List.of(80),
                ScanStatus.COMPLETED, Map.of(80, PortState.CLOSED));
        long second = scan(ScanTechnique.TCP_CONNECT, List.of(80),
                ScanStatus.COMPLETED, Map.of(80, PortState.OPEN));

        ScanComparison comparison = repository.compare(first, second);
        assertTrue(containsPort(comparison.newlyOpen(), 80));
        assertTrue(comparison.newlyObserved().isEmpty());
        assertTrue(comparison.noLongerObserved().isEmpty());
    }

    @Test
    void identicalRequiresFullCoverageAndNoErrors() {
        long first = scan(ScanTechnique.TCP_CONNECT, List.of(80, 443),
                ScanStatus.COMPLETED, Map.of(80, PortState.OPEN, 443, PortState.CLOSED));
        long second = scan(ScanTechnique.TCP_CONNECT, List.of(80, 443),
                ScanStatus.COMPLETED, Map.of(80, PortState.OPEN, 443, PortState.CLOSED));

        ScanComparison comparison = repository.compare(first, second);
        assertTrue(comparison.identical(), comparison.summary());

        long partial = scan(ScanTechnique.TCP_CONNECT, List.of(80, 443),
                ScanStatus.INTERRUPTED, Map.of(80, PortState.OPEN, 443, PortState.CLOSED));
        ScanComparison withPartial = repository.compare(first, partial);
        assertFalse(withPartial.identical(), "a partial scan can never be identical");
        assertFalse(withPartial.errors().isEmpty());
    }

    @Test
    void differentProtocolsAreNotComparedAsIdentical() {
        long tcp = scan(ScanTechnique.TCP_CONNECT, List.of(53),
                ScanStatus.COMPLETED, Map.of(53, PortState.OPEN));
        ScanOptions udpOptions = ScanOptions.builder().technique(ScanTechnique.UDP)
                .timeoutMs(250).threads(2).rateLimit(0).build();
        ScanRequest udpRequest = new ScanRequest(List.of(target), List.of(53), udpOptions,
                "127.0.0.1", "53");
        ScanLease lease = repository.open(udpRequest);
        long udp = lease.scanId();
        lease.accept(new ScanResult(target, 53, Protocol.UDP, ScanTechnique.UDP,
                PortState.OPEN, ServiceInfo.UNKNOWN, "udp", Instant.now(), 1, Confidence.LOW, null));
        lease.flush();
        lease.finish(ScanStatus.COMPLETED, 1, 0, 0, 0, Instant.now());

        ScanComparison comparison = repository.compare(tcp, udp);
        assertFalse(comparison.identical());
        assertTrue(comparison.errors().stream().anyMatch(e -> e.contains("not comparable")),
                comparison.errors().toString());
        assertTrue(comparison.newlyOpen().isEmpty());
        assertTrue(comparison.newlyObserved().isEmpty());
    }

    @Test
    void differentTechniquesMarkFilteredStatesNotComparable() {
        long connect = scan(ScanTechnique.TCP_CONNECT, List.of(80),
                ScanStatus.COMPLETED, Map.of(80, PortState.OPEN_OR_FILTERED));
        long ack = scan(ScanTechnique.TCP_ACK, List.of(80),
                ScanStatus.COMPLETED, Map.of(80, PortState.FILTERED));

        ScanComparison comparison = repository.compare(connect, ack);
        assertTrue(comparison.errors().stream().anyMatch(e -> e.contains("interchangeable")),
                comparison.errors().toString());
        assertTrue(containsPort(comparison.notComparable(), 80),
                comparison.notComparable().toString());
        assertFalse(comparison.identical());
    }

    @Test
    void targetCoverageDifferencesAreReported() {
        long first = scan(ScanTechnique.TCP_CONNECT, List.of(22),
                ScanStatus.COMPLETED, Map.of(22, PortState.CLOSED));
        long second = scan(ScanTechnique.TCP_CONNECT, List.of(22),
                ScanStatus.COMPLETED, Map.of(22, PortState.CLOSED));
        try (ScanLease lease = repository.attach(first)) {
            lease.recordTarget(target, "scanned", "recorded");
        }

        ScanComparison comparison = repository.compare(first, second);
        assertTrue(comparison.errors().stream().anyMatch(e -> e.contains("did not scan")),
                comparison.errors().toString());
        assertFalse(comparison.identical());
    }
}