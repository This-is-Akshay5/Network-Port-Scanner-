package com.nps.storage;

import com.nps.exceptions.StorageException;
import com.nps.models.Finding;
import com.nps.models.ScanRequest;
import com.nps.models.ScanResult;
import com.nps.models.ScanStatus;
import com.nps.models.Target;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Exclusive ownership of one stored scan.
 *
 * <p>A lease carries its own result and finding buffers and always writes with
 * its own scan id. There is no shared "current scan" field to re-bind, so a
 * rejected concurrent scan can never redirect another scan's results. The
 * repository holds at most one lease at a time; closing the lease (normally with
 * try-with-resources) releases it even when the command fails or is cancelled.
 */
public final class ScanLease implements ScanSink {

    private final ScanRepository repository;
    private final long scanId;
    private final List<ScanResult> results = new ArrayList<>(ScanRepository.BATCH_SIZE);
    private final List<Finding> findings = new ArrayList<>(ScanRepository.BATCH_SIZE);
    private boolean closed;
    private boolean finished;
    private ScanStatus terminalStatus;
    private boolean terminalPersistenceFailed;

    ScanLease(ScanRepository repository, long scanId) {
        this.repository = repository;
        this.scanId = scanId;
    }

    public long scanId() {
        return scanId;
    }

    public synchronized boolean closed() {
        return closed;
    }

    public synchronized boolean finished() {
        return finished;
    }

    @Override
    public synchronized void accept(ScanResult result) {
        ensureOpen();
        if (result == null) {
            throw new IllegalArgumentException("result is required");
        }
        results.add(result);
        if (results.size() >= ScanRepository.BATCH_SIZE) {
            repository.writeResults(this, results);
            results.clear();
        }
    }

    @Override
    public synchronized void acceptFinding(Finding finding) {
        ensureOpen();
        if (finding == null) {
            throw new IllegalArgumentException("finding is required");
        }
        findings.add(finding);
        if (findings.size() >= ScanRepository.BATCH_SIZE) {
            repository.writeFindings(this, findings);
            findings.clear();
        }
    }

    @Override
    public synchronized void flush() {
        ensureOpen();
        repository.writeResults(this, results);
        results.clear();
        repository.writeFindings(this, findings);
        findings.clear();
    }

    public synchronized void recordTarget(Target target, String status, String evidence) {
        ensureOpen();
        repository.writeTarget(this, target, status, evidence);
    }

    /**
     * Records the terminal state exactly once. A second finish is ignored so it
     * cannot overwrite the original status; the first writer wins.
     */
    public synchronized void finish(ScanStatus status, long open, long closedPorts,
                                    long filtered, long errors, Instant finishedAt) {
        ensureOpen();
        if (finished) {
            return;
        }
        if (status == null || !status.isTerminal()) {
            throw new StorageException("scan " + scanId + " cannot finish with status " + status);
        }
        flush();
        repository.writeFinish(this, status, open, closedPorts, filtered, errors, finishedAt);
        finished = true;
        terminalStatus = status;
    }

    /**
     * Records a failed or interrupted scan before it finishes normally. The
     * original exception is preserved: a database failure here is not thrown
     * again, the lease is still released by {@link #close()}, and the scan is
     * left unfinished for recovery rather than marked complete.
     */
    public synchronized void abort(Throwable cause) {
        if (finished) {
            return;
        }
        ScanStatus status = cause instanceof InterruptedException
                ? ScanStatus.INTERRUPTED : ScanStatus.FAILED;
        finishWithStoredCounts(status);
    }

    /**
     * Flushes buffered work and records a terminal state whose counters are
     * counted from the persisted results, so an aborted scan reports the work it
     * really completed instead of zeros. A database failure here is recorded but
     * never replaces the original interruption cause. Returns whether the
     * terminal state was written.
     */
    private boolean finishWithStoredCounts(ScanStatus status) {
        try {
            flush();
        } catch (RuntimeException e) {
            // Keep going: the stored rows are still the best available evidence.
            terminalPersistenceFailed = true;
        }
        try {
            ScanRepository.StoredCounts counts = repository.storedCounts(scanId);
            repository.writeFinish(this, status, counts.open(), counts.closed(),
                    counts.filtered(), counts.errors(), Instant.now());
            finished = true;
            terminalStatus = status;
            return true;
        } catch (RuntimeException e) {
            terminalPersistenceFailed = true;
            terminalStatus = status;
            return false;
        }
    }

    /**
     * Flushes buffered work and releases the repository lease. When no terminal
     * status was recorded, the scan is recorded as FAILED rather than left
     * permanently RUNNING. A failure to persist that final state never prevents
     * the lease from being released and is never reported as completion.
     */
    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        try {
            if (!finished) {
                finishWithStoredCounts(ScanStatus.FAILED);
            }
        } finally {
            closed = true;
            results.clear();
            findings.clear();
            repository.release(this);
        }
    }

    public synchronized ScanStatus terminalStatus() {
        return terminalStatus;
    }

    public synchronized boolean terminalPersistenceFailed() {
        return terminalPersistenceFailed;
    }

    private void ensureOpen() {
        if (closed) {
            throw new StorageException("scan lease for scan " + scanId + " is already closed");
        }
    }
}