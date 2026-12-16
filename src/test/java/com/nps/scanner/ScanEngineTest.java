package com.nps.scanner;

import com.nps.analysis.SecurityAnalyzer;
import com.nps.detection.ServiceDetector;
import com.nps.models.DiscoveryMode;
import com.nps.models.PortState;
import com.nps.models.ResultFilter;
import com.nps.models.ScanOptions;
import com.nps.models.ScanProgress;
import com.nps.models.ScanRequest;
import com.nps.models.ScanResult;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
import com.nps.models.Target;
import com.nps.storage.Database;
import com.nps.storage.ScanLease;
import com.nps.storage.ScanRepository;
import com.nps.support.TestServers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanEngineTest {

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

    private ScanRequest request(List<Integer> ports, boolean detection) {
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(300)
                .readTimeoutMs(400)
                .threads(8)
                .rateLimit(0)
                .serviceDetection(detection)
                .discovery(DiscoveryMode.NONE)
                .maxTargets(8)
                .build();
        return new ScanRequest(List.of(target), ports, options, "127.0.0.1",
                ports.size() + " ports");
    }

    @Test
    void scansOpenAndClosedPortsIntoDatabase() throws Exception {
        var http = TestServers.httpServer("nginx/1.24.0");
        int closedOne = TestServers.freeTcpPort();
        int closedTwo = TestServers.freeTcpPort();
        List<Integer> ports = List.of(http.getAddress().getPort(), closedOne, closedTwo);
        try {
            ScanLease lease = repository.open(request(ports, true));
        long scanId = lease.scanId();
            List<ScanResult> displayed = new CopyOnWriteArrayList<>();
            List<ScanProgress> progress = new CopyOnWriteArrayList<>();
            AtomicBoolean started = new AtomicBoolean();
            ScanListener listener = new ScanListener() {
                @Override
                public void onStart(String technique, String protocol) {
                    started.set(true);
                }

                @Override
                public void onResult(ScanResult result) {
                    displayed.add(result);
                }

                @Override
                public void onProgress(ScanProgress snapshot) {
                    progress.add(snapshot);
                }
            };
            ScanOptions options = ScanOptions.fromMap(
                    repository.persistedRequest(scanId).orElseThrow().options());
            ScanEngine engine = new ScanEngine(new ScanRequest(List.of(target), ports, options,
                    "127.0.0.1", "3 ports"), new ScanControl(), lease, listener,
                    new ServiceDetector(300, 400), new SecurityAnalyzer(), null, false);
            ScanStats stats = engine.run();
            lease.finish(stats.status(), stats.openPorts(), stats.closedPorts(),
                    stats.filteredPorts(), stats.errorPorts(), stats.finishedAt());
            lease.flush();

            assertEquals(ScanStatus.COMPLETED, stats.status());
            assertTrue(started.get());
            assertEquals(3, stats.totalProbes());
            assertEquals(3, stats.completedProbes());
            assertEquals(1, stats.openPorts());
            assertEquals(2, stats.closedPorts());
            assertEquals(0, stats.errorPorts());
            assertTrue(progress.stream().anyMatch(p -> p.totalProbes() == 3));
            assertEquals(3, displayed.size());

            List<ScanResult> stored = repository.results(scanId, ResultFilter.all());
            assertEquals(3, stored.size());
            ScanResult open = stored.stream()
                    .filter(r -> r.state() == PortState.OPEN).findFirst().orElseThrow();
            assertEquals("http", open.service().name(), open.evidence());
            assertFalse(open.evidence().isBlank());
        } finally {
            http.stop(0);
        }
    }

    @Test
    void cancellationBeforeStartProducesCancelledStatus() throws Exception {
        List<Integer> ports = List.of(TestServers.freeTcpPort(), TestServers.freeTcpPort(),
                TestServers.freeTcpPort());
        ScanLease lease = repository.open(request(ports, false));
        long scanId = lease.scanId();
        ScanControl control = new ScanControl();
        control.cancel();
        ScanOptions options = ScanOptions.fromMap(
                repository.persistedRequest(scanId).orElseThrow().options());
        ScanEngine engine = new ScanEngine(new ScanRequest(List.of(target), ports, options,
                "127.0.0.1", "3 ports"), control, lease, new ScanListener() {
        }, new ServiceDetector(300, 400), new SecurityAnalyzer(), null, false);
        ScanStats cancelled = engine.run();
        lease.finish(cancelled.status(), cancelled.openPorts(), cancelled.closedPorts(),
                cancelled.filteredPorts(), cancelled.errorPorts(), cancelled.finishedAt());
        lease.flush();

        assertEquals(ScanStatus.CANCELLED, cancelled.status());
        assertEquals(0, cancelled.completedProbes());
        assertEquals(ports.size(), cancelled.skippedProbes());
        assertEquals(0, repository.count(scanId));
    }

    @Test
    void resumeSkipsStoredProbesWithoutDuplicates() throws Exception {
        List<Integer> ports = List.of(TestServers.freeTcpPort(), TestServers.freeTcpPort(),
                TestServers.freeTcpPort(), TestServers.freeTcpPort(), TestServers.freeTcpPort(),
                TestServers.freeTcpPort());
        ScanLease lease = repository.open(request(ports, false));
        long scanId = lease.scanId();
        // Simulate an interrupted scan that already stored two port results.
        lease.accept(new ScanResult(target, ports.get(0), com.nps.models.Protocol.TCP,
                ScanTechnique.TCP_CONNECT, PortState.CLOSED, com.nps.models.ServiceInfo.UNKNOWN,
                "stored before interruption", java.time.Instant.now(), 1,
                com.nps.models.Confidence.HIGH, null));
        lease.accept(new ScanResult(target, ports.get(1), com.nps.models.Protocol.TCP,
                ScanTechnique.TCP_CONNECT, PortState.CLOSED, com.nps.models.ServiceInfo.UNKNOWN,
                "stored before interruption", java.time.Instant.now(), 1,
                com.nps.models.Confidence.HIGH, null));
        lease.flush();
        lease.finish(ScanStatus.INTERRUPTED, 0, 2, 0, 0, java.time.Instant.now());

        ScanOptions options = ScanOptions.fromMap(
                repository.persistedRequest(scanId).orElseThrow().options());
        ScanEngine resumed = new ScanEngine(new ScanRequest(List.of(target), ports, options,
                "127.0.0.1", "6 ports"), new ScanControl(), lease, new ScanListener() {
                }, new ServiceDetector(300, 400), new SecurityAnalyzer(),
                address -> repository.completedPorts(scanId, address.address().getHostAddress()),
                true);
        ScanStats resumedStats = resumed.run();
        lease.finish(resumedStats.status(), resumedStats.openPorts(),
                resumedStats.closedPorts(), resumedStats.filteredPorts(), resumedStats.errorPorts(),
                resumedStats.finishedAt());
        lease.flush();

        assertEquals(ScanStatus.COMPLETED, resumedStats.status());
        List<ScanResult> stored = repository.results(scanId, ResultFilter.all());
        assertEquals(ports.size(), stored.size(), "resume must not duplicate stored results");
        assertEquals(ports.size(), stored.stream().map(ScanResult::port).distinct().count());
        assertEquals(2, resumedStats.skippedProbes(), "the two stored probes must be skipped");
        assertEquals(4, resumedStats.completedProbes());
        assertTrue(repository.completedPorts(scanId, "127.0.0.1").containsAll(ports));
    }

    @Test
    void interruptingTheScanRecordsInterruptedAndSkippedWork() throws Exception {
        List<Integer> ports = new ArrayList<>();
        while (ports.size() < 60) {
            int port = TestServers.freeTcpPort();
            if (!ports.contains(port)) {
                ports.add(port);
            }
        }
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(200)
                .threads(1)
                .rateLimit(20)
                .discovery(DiscoveryMode.NONE)
                .build();
        ScanLease lease = repository.open(new ScanRequest(List.of(target), ports, options,
                "127.0.0.1", "60 ports"));
        ScanEngine engine = new ScanEngine(new ScanRequest(List.of(target), ports, options,
                "127.0.0.1", "60 ports"), new ScanControl(), lease, new ScanListener() {
        }, new ServiceDetector(200, 200), new SecurityAnalyzer(), null, false);
        java.util.concurrent.atomic.AtomicReference<ScanStats> finished =
                new java.util.concurrent.atomic.AtomicReference<>();
        Thread worker = new Thread(() -> finished.set(engine.run()), "nps-test-scan");
        worker.start();
        Thread.sleep(300L);
        worker.interrupt();
        worker.join(15_000L);
        assertFalse(worker.isAlive(), "an interrupted scan must stop instead of waiting forever");
        assertEquals(ScanStatus.INTERRUPTED, finished.get().status(),
                "interruption must be recorded as INTERRUPTED, not CANCELLED or COMPLETED");
        assertTrue(finished.get().skippedProbes() > 0,
                "probes dropped by the interrupt must be counted as skipped");
        lease.close();
    }

    @Test
    void manyClosedPortsUseBoundedWorkers() throws Exception {
        List<Integer> ports = new ArrayList<>();
        while (ports.size() < 40) {
            int port = TestServers.freeTcpPort();
            if (!ports.contains(port)) {
                ports.add(port);
            }
        }
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(200)
                .threads(16)
                .rateLimit(0)
                .discovery(DiscoveryMode.NONE)
                .build();
        ScanLease lease = repository.open(new ScanRequest(List.of(target), ports, options,
                "127.0.0.1", "40 ports"));
        long scanId = lease.scanId();
        ScanEngine engine = new ScanEngine(new ScanRequest(List.of(target), ports, options,
                "127.0.0.1", "40 ports"), new ScanControl(), lease, new ScanListener() {
        }, new ServiceDetector(200, 200), new SecurityAnalyzer(), null, false);
        ScanStats stats = engine.run();
        lease.finish(stats.status(), stats.openPorts(), stats.closedPorts(),
                stats.filteredPorts(), stats.errorPorts(), stats.finishedAt());
        lease.flush();
        assertEquals(40, stats.completedProbes());
        assertEquals(40, repository.count(scanId));
        assertEquals(0, stats.errorPorts());
        assertTrue(stats.duration().toMillis() < 20_000);
    }

    @Test
    void aFailingProgressRendererCannotStopTheScan() throws Exception {
        List<Integer> ports = List.of(TestServers.freeTcpPort());
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(300)
                .readTimeoutMs(400)
                .threads(2)
                .rateLimit(0)
                .discovery(DiscoveryMode.NONE)
                .build();
        ScanLease lease = repository.open(new ScanRequest(List.of(target), ports, options,
                "127.0.0.1", "1 port"));
        ScanEngine engine = new ScanEngine(new ScanRequest(List.of(target), ports, options,
                "127.0.0.1", "1 port"), new ScanControl(), lease, new ScanListener() {
            @Override
            public void onProgress(ScanProgress progress) {
                throw new IllegalStateException("renderer failed");
            }
        }, new ServiceDetector(200, 200), new SecurityAnalyzer(), null, false);
        ScanStats stats = engine.run();
        lease.finish(stats.status(), stats.openPorts(), stats.closedPorts(),
                stats.filteredPorts(), stats.errorPorts(), stats.finishedAt());
        lease.flush();

        assertEquals(ScanStatus.COMPLETED, stats.status(),
                "a progress renderer failure must not change the scan outcome");
        assertEquals(1, stats.completedProbes());
        assertEquals(1, repository.count(scanId(stats, lease)));
    }

    private static long scanId(ScanStats stats, ScanLease lease) {
        assertTrue(stats.completedProbes() > 0);
        return lease.scanId();
    }

}
