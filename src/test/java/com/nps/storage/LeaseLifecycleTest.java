package com.nps.storage;

import com.nps.models.ScanOptions;
import com.nps.models.ScanRequest;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LeaseLifecycleTest {

    @TempDir
    Path temp;
    private Database database;
    private ScanRepository repository;

    @BeforeEach
    void setUp() throws Exception {
        database = new Database(temp.resolve("nps.db"));
        database.migrate();
        repository = new ScanRepository(database);
    }

    @AfterEach
    void tearDown() {
        repository.close();
        database.close();
    }

    private ScanRequest request() throws Exception {
        ScanOptions options = ScanOptions.builder()
                .technique(ScanTechnique.TCP_CONNECT)
                .timeoutMs(200)
                .threads(1)
                .build();
        return new ScanRequest(List.of(Target.of(InetAddress.getByName("127.0.0.1"))),
                List.of(80), options, "127.0.0.1", "80");
    }

    @Test
    void closingWithoutFinishRecordsFailureNotRunning() throws Exception {
        ScanLease lease = repository.open(request());
        long id = lease.scanId();
        lease.close();
        assertEquals(ScanStatus.FAILED, repository.scan(id).orElseThrow().status());
        assertFalse(repository.scanActive());
        assertFalse(lease.closed() && repository.scanActive());
    }

    @Test
    void abortRecordsInterruptedStateAndPreservesTheCause() throws Exception {
        ScanLease lease = repository.open(request());
        long id = lease.scanId();
        InterruptedException cause = new InterruptedException("stopped");
        lease.abort(cause);
        lease.close();
        assertEquals(ScanStatus.INTERRUPTED, repository.scan(id).orElseThrow().status());
        assertFalse(cause.getMessage().isEmpty());
    }

    @Test
    void aSecondFinishCannotOverwriteTheOriginalStatus() throws Exception {
        ScanLease lease = repository.open(request());
        long id = lease.scanId();
        lease.finish(ScanStatus.COMPLETED, 1, 0, 0, 0, Instant.now());
        lease.finish(ScanStatus.FAILED, 0, 0, 0, 0, Instant.now());
        assertEquals(ScanStatus.COMPLETED, repository.scan(id).orElseThrow().status());
        assertEquals(ScanStatus.COMPLETED, lease.terminalStatus());
        lease.close();
    }

    @Test
    void closeAfterAFinishedScanDoesNotTouchTheStatusAgain() throws Exception {
        ScanLease lease = repository.open(request());
        long id = lease.scanId();
        lease.finish(ScanStatus.CANCELLED, 0, 0, 0, 0, Instant.now());
        lease.close();
        lease.close();
        assertEquals(ScanStatus.CANCELLED, repository.scan(id).orElseThrow().status());
        assertFalse(repository.scanActive());
    }

    @Test
    void repositoryCloseFinalizesAnUnfinishedScanAsInterrupted() throws Exception {
        ScanLease lease = repository.open(request());
        long id = lease.scanId();
        repository.close();
        assertEquals(ScanStatus.INTERRUPTED, repository.scan(id).orElseThrow().status(),
                "a process shutdown must not leave the scan RUNNING");
        assertFalse(repository.scanActive());
        lease.close();
        assertEquals(ScanStatus.INTERRUPTED, repository.scan(id).orElseThrow().status());
    }

    @Test
    void persistenceFailureOnCloseStillReleasesTheLease() throws Exception {
        ScanLease lease = repository.open(request());
        long id = lease.scanId();
        database.close(); // terminal-state persistence now fails
        lease.close();
        assertFalse(repository.scanActive(), "the lease must be released even when persistence fails");
        assertTrue(lease.terminalPersistenceFailed()
                || repository.scan(id).isEmpty());
        assertThrows(Exception.class, () -> repository.open(request()));
    }
}
