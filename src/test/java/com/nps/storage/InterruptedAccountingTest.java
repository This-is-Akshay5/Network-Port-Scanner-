package com.nps.storage;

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
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * An interrupted or aborted scan reports the counters of the results it really
 * persisted instead of zeros, records the correct terminal status, and cannot be
 * finalized twice.
 */
class InterruptedAccountingTest {

    @TempDir
    Path temp;

    private ScanRepository repository;
    private Database database;
    private Target target;

    @BeforeEach
    void setUp() throws Exception {
        database = new Database(temp.resolve("nps.db"));
        database.migrate();
        repository = new ScanRepository(database);
        target = Target.of(InetAddress.getByName("127.0.0.1"));
    }

    /**
     * Releases the scan lease and then closes the SQLite connection. The
     * repository owns an active lease but not the {@link Database} it was built
     * with, so closing only the repository leaves {@code nps.db}, {@code -wal} and
     * {@code -shm} open. Windows then cannot delete the temporary directory.
     *
     * <p>Both steps are safe when the test already closed things: the repository
     * close is a no-op without an active lease, the lease close is a no-op when
     * closed, and {@link Database#close()} is idempotent. A failing close must not
     * hide the test result, so each failure is attached instead of thrown.
     */
    @AfterEach
    void tearDown() {
        RuntimeException failure = null;
        if (repository != null) {
            try {
                repository.close();
            } catch (RuntimeException e) {
                failure = e;
            }
            repository = null;
        }
        if (database != null) {
            try {
                database.close();
            } catch (RuntimeException e) {
                if (failure == null) {
                    failure = e;
                } else {
                    failure.addSuppressed(e);
                }
            }
            database = null;
        }
        if (failure != null) {
            throw failure;
        }
    }

    private ScanRequest request() {
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(250)
                .threads(4)
                .rateLimit(0)
                .filter(ResultFilter.all())
                .build();
        return new ScanRequest(List.of(target), List.of(22, 80, 443), options,
                "127.0.0.1", "22,80,443");
    }

    private ScanResult result(int port, PortState state) {
        return new ScanResult(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT, state,
                ServiceInfo.UNKNOWN, "test", Instant.now(), 1, com.nps.models.Confidence.HIGH, null);
    }

    @Test
    void interruptKeepsPersistedCounters() {
        ScanLease lease = repository.open(request());
        long scanId = lease.scanId();
        lease.accept(result(22, PortState.OPEN));
        lease.accept(result(80, PortState.CLOSED));
        lease.accept(result(443, PortState.FILTERED));

        lease.abort(new InterruptedException("Ctrl+C"));

        ScanRecord record = repository.scan(scanId).orElseThrow();
        assertEquals(ScanStatus.INTERRUPTED, record.status());
        assertEquals(1L, record.openPorts());
        assertEquals(1L, record.closedPorts());
        assertEquals(1L, record.filteredPorts());
        assertEquals(0L, record.errorPorts());

        // Repeated interruption before closing must not rewrite the record.
        lease.abort(new InterruptedException("Ctrl+C again"));
        ScanRecord again = repository.scan(scanId).orElseThrow();
        assertEquals(ScanStatus.INTERRUPTED, again.status());
        assertEquals(1L, again.openPorts());
        lease.close();
        assertEquals(ScanStatus.INTERRUPTED, repository.scan(scanId).orElseThrow().status());
    }

    @Test
    void bufferedResultsAreFlushedBeforeTheTerminalState() {
        ScanLease lease = repository.open(request());
        long scanId = lease.scanId();
        lease.accept(result(22, PortState.OPEN));
        lease.accept(result(80, PortState.OPEN));
        // No explicit flush: abort must flush the buffer first.

        lease.abort(new IllegalStateException("internal failure"));

        ScanRecord record = repository.scan(scanId).orElseThrow();
        assertEquals(ScanStatus.FAILED, record.status());
        assertEquals(2L, record.openPorts());
    }

    @Test
    void closingAnUnfinishedScanRecordsFailureWithCounters() {
        ScanLease lease = repository.open(request());
        long scanId = lease.scanId();
        lease.accept(result(443, PortState.ERROR));

        lease.close();

        ScanRecord record = repository.scan(scanId).orElseThrow();
        assertEquals(ScanStatus.FAILED, record.status());
        assertEquals(1L, record.errorPorts());
    }

    @Test
    void repositoryShutdownInterruptsTheActiveScanWithCounters() {
        ScanLease lease = repository.open(request());
        long scanId = lease.scanId();
        lease.accept(result(22, PortState.OPEN));

        repository.close();

        ScanRecord record = repository.scan(scanId).orElseThrow();
        assertEquals(ScanStatus.INTERRUPTED, record.status());
        assertEquals(1L, record.openPorts());
    }

    @Test
    void explicitFinishWinsOverALaterAbort() {
        ScanLease lease = repository.open(request());
        long scanId = lease.scanId();
        lease.accept(result(22, PortState.OPEN));
        lease.finish(ScanStatus.COMPLETED, 1, 0, 0, 0, Instant.now());

        lease.abort(new InterruptedException("late interrupt"));
        lease.close();

        ScanRecord record = repository.scan(scanId).orElseThrow();
        assertEquals(ScanStatus.COMPLETED, record.status());
        assertEquals(1L, record.openPorts());
    }
}
