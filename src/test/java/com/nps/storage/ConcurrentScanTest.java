package com.nps.storage;

import com.nps.exceptions.StorageException;
import com.nps.models.Confidence;
import com.nps.models.DiscoveryMode;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ResultFilter;
import com.nps.models.ScanOptions;
import com.nps.models.ScanRecord;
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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Persistence isolation for concurrent scans.
 *
 * <p>These tests do more than assert that a second lease is rejected: they check
 * that a rejected attempt never creates or modifies a scan record, that results
 * written after the rejection stay attached to the original scan, and that the
 * repository is usable again once the lease is released.
 */
class ConcurrentScanTest {

    @TempDir
    Path temp;

    private Database database;
    private ScanRepository repository;
    private ScanRequest request;
    private Target target;

    @BeforeEach
    void setUp() throws Exception {
        database = new Database(temp.resolve("nps.db"));
        database.migrate();
        repository = new ScanRepository(database);
        target = Target.of(InetAddress.getByName("127.0.0.1"));
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(200)
                .threads(2)
                .rateLimit(0)
                .discovery(DiscoveryMode.NONE)
                .build();
        request = new ScanRequest(List.of(target), List.of(80), options, "127.0.0.1", "80");
    }

    @AfterEach
    void tearDown() {
        repository.close();
        database.close();
    }

    private ScanResult result(int port, PortState state) {
        return new ScanResult(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT, state,
                ServiceInfo.UNKNOWN, "test evidence", Instant.now(), 1, Confidence.HIGH, null);
    }

    @Test
    void rejectedScanCannotChangeTheActiveBindingOrPersistResults() {
        ScanLease first = repository.open(request);
        long firstId = first.scanId();
        assertEquals(firstId, repository.activeScanId());

        // Step 3-4: a second scan is rejected while the first owns the lease.
        StorageException rejected = assertThrows(StorageException.class, () -> repository.open(request));
        assertTrue(rejected.getMessage().contains("already running"), rejected.getMessage());

        // Step 5-7: results persisted after the rejection belong to scan A, and
        // the failed attempt left no RUNNING scan B behind.
        first.accept(result(80, PortState.OPEN));
        first.finish(ScanStatus.COMPLETED, 1, 0, 0, 0, Instant.now());

        List<ScanRecord> history = repository.history(10);
        assertEquals(1, history.size(), "a rejected scan must not create a scan record");
        assertEquals(firstId, history.get(0).id());
        assertEquals(ScanStatus.COMPLETED, history.get(0).status());
        assertEquals(1, repository.count(firstId), "the result must belong to scan A");
        assertEquals(1, repository.results(firstId, ResultFilter.all()).size());

        // Step 8: after A finishes, the repository accepts another scan.
        first.close();
        assertFalse(repository.scanActive());
        try (ScanLease second = repository.open(request)) {
            assertTrue(repository.scanActive());
            second.accept(result(80, PortState.CLOSED));
            second.finish(ScanStatus.COMPLETED, 0, 1, 0, 0, Instant.now());
        }
        assertFalse(repository.scanActive());
        assertEquals(2, repository.history(10).size());
    }

    @Test
    void successiveLeasesKeepTheirOwnResultBuffers() {
        long firstId;
        try (ScanLease first = repository.open(request)) {
            firstId = first.scanId();
            first.accept(result(80, PortState.OPEN));
            first.finish(ScanStatus.COMPLETED, 1, 0, 0, 0, Instant.now());
        }
        // A fresh lease writes under its own scan id, never the finished one.
        long secondId;
        try (ScanLease second = repository.open(request)) {
            secondId = second.scanId();
            second.accept(result(81, PortState.CLOSED));
            second.finish(ScanStatus.COMPLETED, 0, 1, 0, 0, Instant.now());
        }
        assertTrue(secondId != firstId);
        assertEquals(1, repository.count(firstId));
        assertEquals(1, repository.count(secondId));
        assertEquals(PortState.OPEN,
                repository.results(firstId, ResultFilter.all()).get(0).state());
    }

    @Test
    void failedLeaseAcquisitionLeavesNoRunningRecord() {
        try (ScanLease first = repository.open(request)) {
            for (int attempt = 0; attempt < 5; attempt++) {
                assertThrows(StorageException.class, () -> repository.open(request));
            }
            assertEquals(1, repository.history(10).size());
            assertEquals(ScanStatus.RUNNING, repository.scan(first.scanId()).orElseThrow().status());
            assertEquals(0, repository.count(first.scanId()));
        }
    }

    @Test
    void concurrentOpenAttemptsCreateExactlyOneScan() throws Exception {
        int contenders = 6;
        ExecutorService pool = Executors.newFixedThreadPool(contenders);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger acquired = new AtomicInteger();
        AtomicInteger rejected = new AtomicInteger();
        List<ScanLease> leases = new ArrayList<>();
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int i = 0; i < contenders; i++) {
                futures.add(pool.submit(() -> {
                    start.await();
                    try {
                        ScanLease lease = repository.open(request);
                        acquired.incrementAndGet();
                        synchronized (leases) {
                            leases.add(lease);
                        }
                    } catch (StorageException e) {
                        rejected.incrementAndGet();
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> future : futures) {
                future.get(10, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }

        assertEquals(1, acquired.get(), "exactly one concurrent scan may acquire the lease");
        assertEquals(contenders - 1, rejected.get());
        assertEquals(1, repository.history(10).size(), "rejected attempts must not create scans");
        long id = leases.get(0).scanId();
        leases.get(0).accept(result(80, PortState.OPEN));
        leases.get(0).finish(ScanStatus.COMPLETED, 1, 0, 0, 0, Instant.now());
        leases.get(0).close();
        assertEquals(1, repository.count(id));
        assertFalse(repository.scanActive());
    }

    @Test
    void resumeUsesTheSameLeaseRules() {
        long id;
        try (ScanLease scan = repository.open(request)) {
            id = scan.scanId();
        }
        try (ScanLease resumed = repository.attach(id)) {
            assertEquals(id, resumed.scanId());
            assertEquals(id, repository.activeScanId());
            assertThrows(StorageException.class, () -> repository.attach(id),
                    "a concurrent resume of the same scan must be rejected");
            resumed.accept(result(80, PortState.OPEN));
            resumed.finish(ScanStatus.COMPLETED, 1, 0, 0, 0, Instant.now());
        }
        assertFalse(repository.scanActive());
        assertEquals(1, repository.count(id));
    }

    @Test
    void leaseIsReleasedOnFailureAndOnCancellation() {
        long id;
        try (ScanLease lease = repository.open(request)) {
            id = lease.scanId();
            try {
                assertThrows(IllegalStateException.class, () -> {
                    throw new IllegalStateException("simulated scan failure");
                });
            } finally {
                lease.finish(ScanStatus.FAILED, 0, 0, 0, 0, Instant.now());
            }
        }
        assertFalse(repository.scanActive(), "a failure must still release the lease");
        assertEquals(ScanStatus.FAILED, repository.scan(id).orElseThrow().status());

        try (ScanLease cancelled = repository.open(request)) {
            cancelled.finish(ScanStatus.CANCELLED, 0, 0, 0, 0, Instant.now());
        }
        assertFalse(repository.scanActive(), "cancellation must still release the lease");
        assertEquals(2, repository.history(10).size());
    }
}
