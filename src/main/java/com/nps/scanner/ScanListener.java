package com.nps.scanner;

import com.nps.models.ScanProgress;
import com.nps.models.ScanResult;
import com.nps.models.Target;

/**
 * Scan lifecycle callbacks. Implementations are invoked from worker threads and
 * must be thread-safe; they should never block for long.
 */
public interface ScanListener {

    default void onStart(String technique, String protocol) {
    }

    default void onTarget(Target target, String status, String evidence) {
    }

    default void onResult(ScanResult result) {
    }

    default void onProgress(ScanProgress progress) {
    }

    default void onWarning(String message) {
    }

    default void onComplete(ScanStats stats) {
    }
}
