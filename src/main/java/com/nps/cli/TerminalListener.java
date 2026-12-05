package com.nps.cli;

import com.nps.models.PortState;
import com.nps.models.ResultFilter;
import com.nps.models.ScanProgress;
import com.nps.models.ScanResult;
import com.nps.models.Target;
import com.nps.scanner.ScanListener;
import com.nps.scanner.ScanStats;

import java.io.PrintStream;
import java.time.Duration;

/** Streams scan results and a single-line progress indicator to a terminal. */
public final class TerminalListener implements ScanListener {

    private static final int BAR_WIDTH = 20;
    private static final int PROGRESS_WIDTH = 118;

    private final long scanId;
    private final Ansi ansi;
    private final PrintStream out;
    private final ResultFilter displayFilter;
    private final boolean showProgress;
    private final boolean verbose;
    private String lastProgress = "";

    public TerminalListener(long scanId, Ansi ansi, PrintStream out, ResultFilter displayFilter,
                            boolean showProgress, boolean verbose) {
        this.scanId = scanId;
        this.ansi = ansi;
        this.out = out;
        this.displayFilter = displayFilter == null ? ResultFilter.all() : displayFilter;
        this.showProgress = showProgress;
        this.verbose = verbose;
    }

    @Override
    public void onStart(String technique, String protocol) {
        synchronized (out) {
            out.println(ansi.bold("Scan #" + scanId) + "  " + ansi.dim(
                    TerminalText.singleLine(technique, 32) + "/"
                            + TerminalText.singleLine(protocol, 16)));
        }
    }

    @Override
    public void onTarget(Target target, String status, String evidence) {
        if ("scanned".equals(status)) {
            return;
        }
        synchronized (out) {
            clearProgress();
            out.println(ansi.yellow("! ") + TerminalText.singleLine(target.displayHost(), 64) + " "
                    + ansi.dim(TerminalText.singleLine(status, 40) + " ("
                    + TerminalText.singleLine(evidence, 160) + ")"));
        }
    }

    @Override
    public void onResult(ScanResult result) {
        if (!displayFilter.matches(result)) {
            return;
        }
        synchronized (out) {
            clearProgress();
            String state = colorState(result.state());
            String service = result.service() == null ? "unknown"
                    : TerminalText.singleLine(result.service().name(), 48);
            String version = result.service() == null ? ""
                    : TerminalText.singleLine(result.service().describe(), 64);
            if ("unknown".equalsIgnoreCase(service)) {
                version = "";
            }
            out.println(TerminalOutput.pad(result.port() + "/" + result.protocol().id(), 10)
                    + TerminalOutput.pad(state, 14)
                    + TerminalOutput.pad(TerminalOutput.truncate(service, 14), 16)
                    + (version == null || "unknown".equalsIgnoreCase(service) ? "" : version));
            if (verbose && result.evidence() != null && !result.evidence().isBlank()) {
                out.println(ansi.dim("        evidence: " +
                        TerminalText.singleLine(result.evidence(), 200)));
            }
        }
    }

    private String colorState(PortState state) {
        String label = state.label();
        return switch (state) {
            case OPEN -> ansi.green(label);
            case CLOSED -> ansi.dim(label);
            case ERROR -> ansi.red(label);
            case OPEN_OR_FILTERED, FILTERED, FILTERED_OR_UNKNOWN, UNFILTERED -> ansi.yellow(label);
            default -> label;
        };
    }

    @Override
    public void onProgress(ScanProgress progress) {
        if (!showProgress) {
            return;
        }
        int percent = progress.percent();
        int filled = Math.round(BAR_WIDTH * percent / 100f);
        StringBuilder bar = new StringBuilder("[");
        bar.append("#".repeat(Math.max(0, Math.min(BAR_WIDTH, filled))));
        bar.append(".".repeat(Math.max(0, BAR_WIDTH - filled)));
        bar.append("]");
        String eta = progress.hasReliableEta()
                ? formatDuration(progress.eta()) : "--";
        // Elapsed time comes from the scan's monotonic clock. ETA is shown as
        // "--" whenever the measured rate is too unstable to estimate with.
        String line = " " + bar + " " + TerminalOutput.pad(percent + "%", 4)
                + TerminalOutput.pad(progress.completedProbes() + "/" + progress.totalProbes(), 14)
                + " open " + TerminalOutput.pad(Long.toString(progress.openPorts()), 5)
                + " closed " + TerminalOutput.pad(Long.toString(progress.closedPorts()), 6)
                + " filt " + TerminalOutput.pad(Long.toString(progress.filteredPorts()), 5)
                + " " + TerminalOutput.pad(String.format("%.0f/s", progress.currentRate()), 7)
                + " elapsed " + TerminalOutput.pad(formatDuration(progress.elapsed()), 8)
                + " eta " + eta;
        synchronized (out) {
            String truncated = TerminalOutput.truncate(line, PROGRESS_WIDTH);
            int padding = Math.max(0, lastProgress.length() - truncated.length());
            out.print("\r" + truncated + " ".repeat(padding));
            out.flush();
            lastProgress = truncated;
        }
    }

    @Override
    public void onWarning(String message) {
        synchronized (out) {
            clearProgress();
            out.println(ansi.yellow("! ") + TerminalText.singleLine(message, 300));
        }
    }

    @Override
    public void onComplete(ScanStats stats) {
        synchronized (out) {
            clearProgress();
            out.println();
        }
    }

    private void clearProgress() {
        if (!showProgress) {
            return;
        }
        if (!lastProgress.isEmpty()) {
            out.print("\r" + " ".repeat(lastProgress.length()) + "\r");
            out.flush();
            lastProgress = "";
        }
    }

    private static String formatDuration(Duration duration) {
        long seconds = Math.max(0, duration.toSeconds());
        if (seconds < 60) {
            return seconds + "s";
        }
        return (seconds / 60) + "m" + (seconds % 60) + "s";
    }
}
