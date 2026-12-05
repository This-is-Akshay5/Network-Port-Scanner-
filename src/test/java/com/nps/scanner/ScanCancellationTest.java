package com.nps.scanner;

import com.nps.analysis.SecurityAnalyzer;
import com.nps.detection.ServiceDetector;
import com.nps.models.DiscoveryMode;
import com.nps.models.ScanOptions;
import com.nps.models.ScanRequest;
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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Cancellation mid-scan must stop the scan and preserve what was already stored. */
class ScanCancellationTest {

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

    @Test
    void cancellingMidScanYieldsCancelledStatusAndExactPersistence() throws Exception {
        List<Integer> ports = uniqueClosedPorts(300);
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(300)
                .threads(4)
                .rateLimit(200)
                .discovery(DiscoveryMode.NONE)
                .build();
        ScanRequest request = new ScanRequest(List.of(target), ports, options, "127.0.0.1",
                "300 ports");
        ScanLease lease = repository.open(request);
        long scanId = lease.scanId();

        ScanControl control = new ScanControl();
        Thread canceller = new Thread(() -> {
            try {
                Thread.sleep(150L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            control.cancel();
        }, "test-canceller");
        canceller.setDaemon(true);
        canceller.start();

        ScanEngine engine = new ScanEngine(request, control, lease, new ScanListener() {
        }, new ServiceDetector(300, 300), new SecurityAnalyzer(), null, false);
        ScanStats stats = engine.run();
        lease.finish(stats.status(), stats.openPorts(), stats.closedPorts(),
                stats.filteredPorts(), stats.errorPorts(), stats.finishedAt());
        lease.flush();

        assertEquals(ScanStatus.CANCELLED, stats.status(),
                "an interrupted scan must not be recorded as completed");
        assertTrue(stats.completedProbes() < stats.totalProbes(),
                "cancellation should have stopped the scan early");
        assertEquals(stats.completedProbes(), repository.count(scanId),
                "every completed probe must be persisted exactly once");
        assertEquals(ScanStatus.CANCELLED, repository.scan(scanId).orElseThrow().status());
        assertTrue(stats.skippedProbes() > 0);
        assertTrue(repository.integrityCheck());
    }

    @Test
    void cancellationBeforeStartStoresNothingAndIsCancelled() throws Exception {
        List<Integer> ports = uniqueClosedPorts(20);
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(200)
                .threads(2)
                .rateLimit(0)
                .discovery(DiscoveryMode.NONE)
                .build();
        ScanRequest request = new ScanRequest(List.of(target), ports, options, "127.0.0.1",
                "20 ports");
        ScanLease lease = repository.open(request);
        long scanId = lease.scanId();
        ScanControl control = new ScanControl();
        control.cancel();

        ScanStats stats = new ScanEngine(request, control, lease, new ScanListener() {
        }, new ServiceDetector(200, 200), new SecurityAnalyzer(), null, false).run();
        lease.finish(stats.status(), 0, 0, 0, 0, stats.finishedAt());
        lease.flush();

        assertEquals(ScanStatus.CANCELLED, stats.status());
        assertEquals(0, stats.completedProbes());
        assertEquals(0, repository.count(scanId));
    }

    @Test
    void storageFailureIsNotReportedAsCompleted() throws Exception {
        List<Integer> ports = uniqueClosedPorts(5);
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(200)
                .threads(2)
                .rateLimit(0)
                .discovery(DiscoveryMode.NONE)
                .build();
        ScanRequest request = new ScanRequest(List.of(target), ports, options, "127.0.0.1",
                "5 ports");

        // A closed database makes every result write fail. The engine must stop
        // and report FAILED instead of presenting a completed empty scan.
        Database closedDb = new Database(temp.resolve("closed.db"));
        closedDb.migrate();
        ScanRepository failing = new ScanRepository(closedDb);
        // Acquire the lease while the database is healthy, then break the writes.
        ScanLease lease = failing.open(request);
        closedDb.close();

        ScanStats stats = new ScanEngine(request, new ScanControl(), lease,
                new ScanListener() {
                }, new ServiceDetector(200, 200), new SecurityAnalyzer(), null, false).run();

        assertEquals(ScanStatus.FAILED, stats.status(),
                "a persistence failure must not be reported as completed");
        try {
            lease.close();
        } catch (com.nps.exceptions.StorageException expected) {
            // The database is closed, so the final flush fails as expected.
        }
        assertFalse(failing.scanActive(), "the lease must be released even on failure");
    }

    private static List<Integer> uniqueClosedPorts(int count) throws Exception {
        List<Integer> ports = new ArrayList<>(count);
        while (ports.size() < count) {
            int port = TestServers.freeTcpPort();
            if (!ports.contains(port)) {
                ports.add(port);
            }
        }
        return ports;
    }
}
