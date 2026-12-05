package com.nps.storage;

import com.nps.models.Finding;
import com.nps.models.ScanResult;

/**
 * Destination for streaming scan results. Implementations must keep memory
 * bounded: results are forwarded to the terminal and persisted, never collected
 * in an unbounded in-memory list.
 */
public interface ScanSink extends AutoCloseable {

    void accept(ScanResult result);

    void acceptFinding(Finding finding);

    void flush();

    @Override
    default void close() {
        flush();
    }
}
