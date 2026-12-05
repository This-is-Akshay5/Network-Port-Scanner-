package com.nps.cli.commands;

import com.nps.models.ScanProgress;
import com.nps.models.ScanResult;
import com.nps.models.Target;
import com.nps.scanner.ScanListener;
import com.nps.scanner.ScanStats;
import com.nps.storage.ScanLease;

/** Persists per-target discovery status while forwarding display callbacks. */
public final class PersistingListener implements ScanListener {

    private final ScanLease lease;
    private final ScanListener delegate;

    public PersistingListener(ScanLease lease, ScanListener delegate) {
        this.lease = lease;
        this.delegate = delegate;
    }

    @Override
    public void onStart(String technique, String protocol) {
        delegate.onStart(technique, protocol);
    }

    @Override
    public void onTarget(Target target, String status, String evidence) {
        lease.recordTarget(target, status, evidence);
        delegate.onTarget(target, status, evidence);
    }

    @Override
    public void onResult(ScanResult result) {
        delegate.onResult(result);
    }

    @Override
    public void onProgress(ScanProgress progress) {
        delegate.onProgress(progress);
    }

    @Override
    public void onWarning(String message) {
        delegate.onWarning(message);
    }

    @Override
    public void onComplete(ScanStats stats) {
        delegate.onComplete(stats);
    }
}
