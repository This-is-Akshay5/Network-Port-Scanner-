package com.nps.discovery;

/**
 * Bounded operation budget for one multicast discovery command.
 *
 * <p>Multicast discovery is a separate command from a port scan, so it has its
 * own budget instead of borrowing the scan's probe budget. Three independent
 * bounds apply to one command:
 * <ul>
 *   <li><b>Group requests</b>: exactly one query per joined group.</li>
 *   <li><b>Replies by count</b>: at most {@value #MAX_RESPONSES} accepted
 *       replies, so a flood cannot exhaust memory.</li>
 *   <li><b>Replies by bytes</b>: at most {@value #MAX_RESPONSE_BYTES} accepted
 *       reply bytes in total, independent of the per-message length limit
 *       already enforced by message validation.</li>
 * </ul>
 *
 * <p>The command deadline is enforced separately by
 * {@link MulticastDiscovery}: no request is sent and no reply is read after it.
 * A reply rejected by a bound is counted, never silently discarded, and the
 * planned and actual operation counts stay visible in the outcome. The budget
 * is thread-safe even though one command normally uses a single thread.
 */
public final class MulticastBudget {

    /** Hard bound on accepted replies for one command. */
    public static final int MAX_RESPONSES = 4096;

    /** Hard bound on accepted reply bytes for one command (8 MiB). */
    public static final long MAX_RESPONSE_BYTES = 8L * 1024L * 1024L;

    private final int requestLimit;
    private int requests;
    private int accepted;
    private long acceptedBytes;
    private long droppedRequests;
    private long droppedByCount;
    private long droppedBySize;

    /** @param groupRequests number of groups this command may query */
    public MulticastBudget(int groupRequests) {
        if (groupRequests < 0) {
            throw new IllegalArgumentException("multicast request budget must not be negative");
        }
        this.requestLimit = groupRequests;
    }

    /** Reserves one group query. False once the request bound is reached. */
    public synchronized boolean tryRequest() {
        if (requests >= requestLimit) {
            droppedRequests++;
            return false;
        }
        requests++;
        return true;
    }

    /** Reserves acceptance of one validated reply of {@code length} bytes. */
    public synchronized boolean tryAccept(int length) {
        if (accepted >= MAX_RESPONSES) {
            droppedByCount++;
            return false;
        }
        if (length <= 0 || acceptedBytes + length > MAX_RESPONSE_BYTES) {
            droppedBySize++;
            return false;
        }
        accepted++;
        acceptedBytes += length;
        return true;
    }

    public int requestLimit() {
        return requestLimit;
    }

    public synchronized long requestsSent() {
        return requests;
    }

    public synchronized long responsesAccepted() {
        return accepted;
    }

    public synchronized long acceptedBytes() {
        return acceptedBytes;
    }

    public synchronized long droppedRequests() {
        return droppedRequests;
    }

    public synchronized long droppedByCount() {
        return droppedByCount;
    }

    public synchronized long droppedBySize() {
        return droppedBySize;
    }

    /** Requests plus the reply-count bound: the planned maximum. */
    public synchronized long plannedOperations() {
        return (long) requestLimit + MAX_RESPONSES;
    }

    /** Group requests actually sent plus replies actually accepted. */
    public synchronized long actualOperations() {
        return (long) requests + accepted;
    }
}
