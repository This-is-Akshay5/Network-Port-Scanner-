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
import java.net.ServerSocket;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Overall scan deadline: scheduling stops, sockets close, status is partial. */
class DeadlineTest {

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
    void deadlineExpiresAndBlocksFurtherWork() throws Exception {
        ScanControl control = new ScanControl();
        control.setDeadline(Duration.ofMillis(30));
        Thread.sleep(60L);
        assertTrue(control.isExpired());
        assertEquals(0L, control.remainingMillis());
        assertThrows(InterruptedException.class, control::checkpoint);
    }

    @Test
    void expiryClosesRegisteredSocketsSoBlockedOperationsUnwind() throws Exception {
        ScanControl control = new ScanControl();
        ServerSocket socket = new ServerSocket(0);
        control.register(socket);
        control.expire();
        assertTrue(socket.isClosed(), "expiry must close an active socket");
        control.unregister(socket);
    }

    @Test
    void deadlineStopsSchedulingAndRecordsAPartialScan() throws Exception {
        List<Integer> ports = new ArrayList<>();
        while (ports.size() < 120) {
            int port = TestServers.freeTcpPort();
            if (!ports.contains(port)) {
                ports.add(port);
            }
        }
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(2_000)
                .threads(4)
                .rateLimit(40)
                .discovery(DiscoveryMode.NONE)
                .serviceDetection(true)
                .build();
        ScanRequest request = new ScanRequest(List.of(target), ports, options, "127.0.0.1",
                "120 ports");
        ScanLease lease = repository.open(request);
        long scanId = lease.scanId();
        ScanControl control = new ScanControl();
        control.setDeadline(Duration.ofMillis(300));

        long start = System.nanoTime();
        ScanStats stats = new ScanEngine(request, control, lease, new ScanListener() {
        }, new ServiceDetector(2_000, 2_000), new SecurityAnalyzer(), null, false).run();
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        lease.finish(stats.status(), stats.openPorts(), stats.closedPorts(),
                stats.filteredPorts(), stats.errorPorts(), stats.finishedAt());

        assertEquals(ScanStatus.PARTIAL, stats.status(),
                "a deadline makes the scan partial, never completed");
        assertTrue(stats.completedProbes() < stats.totalProbes());
        assertTrue(elapsedMs < 5_000L,
                "the deadline must stop the scan well before every socket timeout: "
                        + elapsedMs + " ms");
        assertTrue(elapsedMs >= 250L, "the scan should run until the deadline");
        assertFalse(stats.warnings().contains("deadline"));
        assertTrue(repository.integrityCheck());
        lease.close();
    }

    @Test
    void anExpiredDeadlineDoesNotStartServiceDetection() throws Exception {
        ScanControl control = new ScanControl();
        control.setDeadline(Duration.ofMillis(1));
        Thread.sleep(10L);
        List<Integer> ports = List.of(TestServers.freeTcpPort());
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(300)
                .threads(1)
                .rateLimit(0)
                .serviceDetection(true)
                .discovery(DiscoveryMode.NONE)
                .build();
        ScanRequest request = new ScanRequest(List.of(target), ports, options, "127.0.0.1", "1 port");
        ScanLease lease = repository.open(request);
        long scanId = lease.scanId();
        ScanStats stats = new ScanEngine(request, control, lease, new ScanListener() {
        }, new ServiceDetector(300, 300), new SecurityAnalyzer(), null, false).run();
        lease.finish(stats.status(), 0, 0, 0, 0, stats.finishedAt());
        assertEquals(ScanStatus.PARTIAL, stats.status());
        assertEquals(0, repository.count(scanId), "no probe may run after the deadline");
        lease.close();
    }
}