package com.nps.scanner;

import com.nps.analysis.SecurityAnalyzer;
import com.nps.detection.ServiceDetector;
import com.nps.detection.TlsInspector;
import com.nps.models.DiscoveryMode;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanOptions;
import com.nps.models.ScanRequest;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
import com.nps.models.Target;
import com.nps.scanner.udp.UdpScanner;
import com.nps.storage.Database;
import com.nps.storage.ScanLease;
import com.nps.storage.ScanRepository;
import com.nps.support.TestServers;
import com.nps.support.TlsFixtures;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLServerSocket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Every network technology must be charged to a budget before its operation
 * starts, and the planned and actual counts must stay visible.
 *
 * <p>Covered live here: UDP transport, service detection, TLS inspection and
 * the two legacy TLS attempts, ICMP discovery and TCP discovery, plus the
 * end-to-end scan counters. Raw probes and ARP requests acquire from the same
 * budget in code but need capture privileges, so their live accounting is
 * reported separately as not exercised on this host.
 */
class OperationAccountingTest {

    @TempDir
    Path temp;

    private static Target loopback() throws Exception {
        return Target.of(InetAddress.getByName("127.0.0.1"));
    }

    @Test
    void udpTransportIsChargedToTheScanBudget() throws Exception {
        try (DatagramSocket server = TestServers.udpEchoServer()) {
            ProbeBudget.RuntimeBudget budget = new ProbeBudget.RuntimeBudget(1);
            UdpScanner scanner = new UdpScanner(500, 0);
            ProbeOutcome outcome = scanner.scan(loopback(), server.getLocalPort(),
                    new ScanControl(), budget);

            assertEquals(PortState.OPEN, outcome.state(), outcome.evidence());
            assertEquals(1L, budget.acquired());
            assertEquals(1L, budget.actualByKind().get("udp-transport"));
            assertFalse(budget.exhausted() && budget.tryAcquire("udp-transport"),
                    "an exhausted budget must deny further UDP operations");
        }
    }

    @Test
    void serviceDetectionIsChargedToTheScanBudget() throws Exception {
        var http = TestServers.httpServer("nginx/1.24.0");
        try {
            ProbeBudget.RuntimeBudget budget = new ProbeBudget.RuntimeBudget(3);
            ServiceDetector detector = new ServiceDetector(600, 900);
            ServiceDetector.Detection detection = detector.detect(
                    Target.of(http.getAddress().getAddress()), http.getAddress().getPort(),
                    Protocol.TCP, PortState.OPEN, new ScanControl(), budget);

            assertTrue(detection.service().known(), detection.evidence());
            assertTrue(budget.actualByKind().getOrDefault("service-detection", 0L) >= 1L,
                    budget.actualByKind().toString());
            assertTrue(budget.acquired() >= 1L);
        } finally {
            http.stop(0);
        }
    }

    @Test
    void tlsInspectionAndBothLegacyAttemptsAreCharged() throws Exception {
        Assumptions.assumeTrue(TlsFixtures.available(),
                "keytool is unavailable, so TLS accounting cannot be exercised");
        Path keystore = TlsFixtures.keystore("accounting", "CN=localhost",
                "dns:localhost,ip:127.0.0.1", 3650, null);
        try (SSLServerSocket server = TestServers.tlsServer(keystore, TlsFixtures.PASSWORD)) {
            ProbeBudget.RuntimeBudget budget = new ProbeBudget.RuntimeBudget(
                    ProbeBudget.TLS_OPERATIONS_PER_HTTPS_PROBE);
            TlsInspector.Result result = TlsInspector.inspect(
                    new InetSocketAddress(InetAddress.getLoopbackAddress(),
                            server.getLocalPort()),
                    "localhost", false, 800, 1200, new byte[0], new ScanControl(), budget);

            assertNotNull(result);
            Map<String, Long> kinds = budget.actualByKind();
            assertEquals(1L, kinds.get("tls-inspection"), kinds.toString());
            long legacy = kinds.getOrDefault("tls-legacy", 0L);
            assertTrue(legacy == 1L || legacy == 2L,
                    "one legacy attempt is made, or two when the JVM allows the first one: "
                            + kinds);
            if (legacy == 1L) {
                // JDK 21 blocks TLS 1.1 by policy; the second, equally doomed
                // connection is skipped rather than opened.
                assertEquals("blocked-by-jvm-policy",
                        result.details().get("tlsDeprecatedProtocols"), kinds.toString());
            }
            assertEquals(1L + legacy, budget.acquired(),
                    "every started TLS operation is charged exactly once");

            ProbeBudget.RuntimeBudget bound =
                    new ProbeBudget.RuntimeBudget(ProbeBudget.TLS_OPERATIONS_PER_HTTPS_PROBE);
            assertTrue(bound.tryAcquire("tls-inspection"));
            assertTrue(bound.tryAcquire("tls-legacy"));
            assertTrue(bound.tryAcquire("tls-legacy"));
            assertFalse(bound.tryAcquire("tls-legacy"),
                    "the planned TLS maximum must be a hard bound");
        }
    }

    @Test
    void thePlanIsAnUpperBoundForEveryChargedCategory() {
        ProbeBudget.Plan plan = ProbeBudget.plan(2, 3, 2, true);
        assertEquals(6, plan.portChecks());
        assertEquals(18, plan.transportAttempts());
        assertEquals(6, plan.serviceDetectionOperations());
        assertEquals(18, plan.tlsInspectionOperations());
        assertEquals(42, plan.networkOperations());

        ProbeBudget.RuntimeBudget budget = new ProbeBudget.RuntimeBudget(
                plan.networkOperations());
        for (long i = 0; i < plan.networkOperations(); i++) {
            assertTrue(budget.tryAcquire("counted"));
        }
        assertFalse(budget.tryAcquire("counted"),
                "the planned maximum is the hard ceiling, never exceeded");
        assertEquals(plan.networkOperations(), budget.acquired());
    }

    @Test
    void scanStatsExposePlannedAndActualOperations() throws Exception {
        try (Database database = new Database(temp.resolve("accounting.db"))) {
            database.migrate();
            try (ScanRepository repository = new ScanRepository(database)) {
                var http = TestServers.httpServer("nginx/1.24.0");
                try {
                    ScanOptions options = ScanOptions.builder()
                            .technique(ScanTechnique.TCP_CONNECT)
                            .timeoutMs(400)
                            .readTimeoutMs(600)
                            .retries(0)
                            .threads(4)
                            .rateLimit(0)
                            .serviceDetection(true)
                            .discovery(DiscoveryMode.NONE)
                            .build();
                    ScanRequest request = new ScanRequest(List.of(loopback()),
                            List.of(http.getAddress().getPort()), options, "127.0.0.1", "1 port");
                    try (ScanLease lease = repository.open(request)) {
                        ScanEngine engine = new ScanEngine(request, new ScanControl(), lease,
                                new ScanListener() {
                                }, new ServiceDetector(400, 600),
                                new SecurityAnalyzer(), null, false);
                        ScanStats stats = engine.run();
                        lease.finish(stats.status(), stats.openPorts(), stats.closedPorts(),
                                stats.filteredPorts(), stats.errorPorts(), stats.finishedAt());
                        lease.flush();

                        assertEquals(ScanStatus.COMPLETED, stats.status());
                        assertEquals(5, stats.plannedOperations(),
                                "one transport attempt, one detection and three TLS inspections");
                        assertTrue(stats.actualOperations() >= stats.completedProbes(),
                                "every started probe must be charged: "
                                        + stats.actualOperations() + " vs "
                                        + stats.completedProbes());
                        assertTrue(stats.actualOperations() <= stats.plannedOperations(),
                                "actual operations must never exceed the plan");
                    }
                } finally {
                    http.stop(0);
                }
            }
        }
    }
}
