package com.nps.discovery;

import com.nps.models.DiscoveryMode;
import com.nps.models.Target;
import com.nps.scanner.ProbeBudget;
import com.nps.scanner.ScanControl;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Discovery results are consumed in completion order, not submission order.
 *
 * <p>A slow early target must never hide a later target that already answered.
 * The probes are deterministic fixtures driven by latches; no public host is
 * contacted and no physical network is required. All addresses are TEST-NET-1
 * literals, and the production discovery pipeline (submission, the shared
 * budget, the deadline, cancellation and executor shutdown) runs unchanged.
 */
class DiscoveryCompletionOrderTest {

    private static Target target(String literal) throws Exception {
        return Target.of(InetAddress.getByName(literal));
    }

    private static boolean discoveryThreadAlive() {
        for (Thread thread : Thread.getAllStackTraces().keySet()) {
            if (thread.isAlive() && thread.getName().startsWith("nps-discover-")) {
                return true;
            }
        }
        return false;
    }

    @Test
    void fastTargetsAreNotLostWhenAnEarlierTargetIsSlow() throws Exception {
        Target slow = target("192.0.2.1");
        Target fastOne = target("192.0.2.2");
        Target fastTwo = target("192.0.2.3");
        ScanControl control = new ScanControl();
        control.setDeadline(Duration.ofMillis(1500));

        CountDownLatch slowStarted = new CountDownLatch(1);
        DiscoveryService.SocketProbe probe = (address, port, ctl, runtime, deadline) -> {
            if (address.equals(slow.address())) {
                slowStarted.countDown();
                try {
                    // Blocks until the deadline cancels the worker: this is the
                    // "slow first target" that used to block collection.
                    Thread.sleep(10_000L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
                return new DiscoveryService.Outcome(false, true, "timeout");
            }
            return new DiscoveryService.Outcome(true, true, "connection established");
        };

        DiscoveryService service = new DiscoveryService(5000, null, new int[]{80}, probe);
        DiscoveryResult result = service.discover(List.of(slow, fastOne, fastTwo),
                DiscoveryMode.TCP, control);

        assertEquals(0, slowStarted.getCount(), "the slow probe must have started");
        assertTrue(result.isAlive(fastOne), "a fast later target must be reported alive");
        assertTrue(result.isAlive(fastTwo), "a fast later target must be reported alive");
        assertFalse(result.isAlive(slow));
        assertFalse(result.unresponsive().contains(slow.address()),
                "an interrupted probe is not proof that the host is offline");
        assertTrue(result.isUnchecked(slow.address()),
                "the slow target must be unchecked, not unresponsive: "
                        + result.evidenceFor(slow.address()));
        assertTrue(control.isExpired());
    }

    @Test
    void firstTargetTimesOutWhileLaterTargetsAlreadyCompleted() throws Exception {
        Target slow = target("192.0.2.10");
        Target fast = target("192.0.2.11");
        CountDownLatch slowStarted = new CountDownLatch(1);

        DiscoveryService.SocketProbe probe = (address, port, ctl, runtime, deadline) -> {
            if (address.equals(slow.address())) {
                slowStarted.countDown();
                try {
                    Thread.sleep(400L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
                return new DiscoveryService.Outcome(false, true, "timeout");
            }
            return new DiscoveryService.Outcome(true, true, "connection established");
        };

        DiscoveryService service = new DiscoveryService(5000, null, new int[]{80}, probe);
        DiscoveryResult result = service.discover(List.of(slow, fast), DiscoveryMode.TCP,
                new ScanControl());

        assertEquals(0, slowStarted.getCount());
        assertTrue(result.isAlive(fast));
        assertTrue(result.unresponsive().contains(slow.address()),
                "a completed timeout is a genuine unresponsive result");
        assertTrue(result.wasChecked(slow.address()));
        assertFalse(result.isUnchecked(slow.address()));
    }

    @Test
    void mixedResponsiveAndUnresponsiveTargetsAreAllChecked() throws Exception {
        Target aliveOne = target("192.0.2.20");
        Target dead = target("192.0.2.21");
        Target aliveTwo = target("192.0.2.22");
        DiscoveryService.SocketProbe probe = (address, port, ctl, runtime, deadline) ->
                address.equals(dead.address())
                        ? new DiscoveryService.Outcome(false, true, "no route to host")
                        : new DiscoveryService.Outcome(true, true, "connection refused (host responded)");

        DiscoveryService service = new DiscoveryService(1000, null, new int[]{80}, probe);
        DiscoveryResult result = service.discover(List.of(aliveOne, dead, aliveTwo),
                DiscoveryMode.TCP, new ScanControl());

        assertTrue(result.isAlive(aliveOne));
        assertTrue(result.isAlive(aliveTwo));
        assertTrue(result.unresponsive().contains(dead.address()));
        assertTrue(result.unchecked().isEmpty(), "every target was attempted");
    }

    @Test
    void deadlineExpiresWithCompletedAndPendingResults() throws Exception {
        Target fast = target("192.0.2.30");
        Target pendingOne = target("192.0.2.31");
        Target pendingTwo = target("192.0.2.32");
        ScanControl control = new ScanControl();
        control.setDeadline(Duration.ofMillis(600));

        AtomicInteger started = new AtomicInteger();
        DiscoveryService.SocketProbe probe = (address, port, ctl, runtime, deadline) -> {
            started.incrementAndGet();
            if (address.equals(fast.address())) {
                return new DiscoveryService.Outcome(true, true, "connection established");
            }
            try {
                Thread.sleep(10_000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw e;
            }
            return new DiscoveryService.Outcome(false, true, "timeout");
        };

        DiscoveryService service = new DiscoveryService(5000, null, new int[]{80}, probe);
        DiscoveryResult result = service.discover(List.of(fast, pendingOne, pendingTwo),
                DiscoveryMode.TCP, control);

        assertTrue(result.isAlive(fast), "a completed result before the deadline must be kept");
        assertTrue(result.isUnchecked(pendingOne.address()));
        assertTrue(result.isUnchecked(pendingTwo.address()));
        assertTrue(result.evidenceFor(pendingOne.address()).contains("deadline")
                        || result.evidenceFor(pendingOne.address()).contains("not checked"),
                result.evidenceFor(pendingOne.address()));
        assertTrue(control.isExpired());
        assertFalse(discoveryThreadAlive(), "executor termination must be bounded");
    }

    @Test
    void cancellationDuringDiscoveryKeepsCompletedResults() throws Exception {
        Target fast = target("192.0.2.40");
        Target pending = target("192.0.2.41");
        ScanControl control = new ScanControl();
        CountDownLatch pendingStarted = new CountDownLatch(1);

        DiscoveryService.SocketProbe probe = (address, port, ctl, runtime, deadline) -> {
            if (address.equals(fast.address())) {
                return new DiscoveryService.Outcome(true, true, "connection established");
            }
            pendingStarted.countDown();
            try {
                Thread.sleep(10_000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw e;
            }
            return new DiscoveryService.Outcome(false, true, "timeout");
        };

        Thread canceller = new Thread(() -> {
            try {
                if (pendingStarted.await(5, TimeUnit.SECONDS)) {
                    control.cancel();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, "nps-test-discovery-cancel-later");
        canceller.start();

        DiscoveryService service = new DiscoveryService(5000, null, new int[]{80}, probe);
        DiscoveryResult result = service.discover(List.of(fast, pending), DiscoveryMode.TCP,
                control);
        canceller.join(5_000L);

        assertTrue(control.isCancelled());
        assertTrue(result.isAlive(fast), "completed work survives cancellation");
        assertTrue(result.isUnchecked(pending.address()));
        assertFalse(result.unresponsive().contains(pending.address()));
        assertFalse(discoveryThreadAlive());
    }

    @Test
    void runtimeBudgetExhaustionLeavesTargetsUnchecked() throws Exception {
        Target first = target("192.0.2.50");
        Target second = target("192.0.2.51");
        Target third = target("192.0.2.52");
        ProbeBudget.RuntimeBudget budget = new ProbeBudget.RuntimeBudget(1L);
        AtomicInteger started = new AtomicInteger();

        DiscoveryService.SocketProbe probe = (address, port, ctl, runtime, deadline) -> {
            if (runtime == null || !runtime.tryAcquire("discovery-tcp")) {
                return new DiscoveryService.Outcome(false, false,
                        "not checked: discovery budget exhausted before the TCP probe");
            }
            started.incrementAndGet();
            return new DiscoveryService.Outcome(true, true, "connection established");
        };

        DiscoveryService service = new DiscoveryService(1000, null, new int[]{80}, probe);
        DiscoveryResult result = service.discover(List.of(first, second, third),
                DiscoveryMode.TCP, new ScanControl(), budget);

        assertEquals(1L, budget.acquired(), "the shared budget must not be exceeded");
        assertEquals(1, started.get(), "no probe may start after budget exhaustion");
        assertEquals(1, result.alive().size());
        assertEquals(2, result.unchecked().size(),
                "targets that never probed must be unchecked, not unresponsive");
    }

    @Test
    void allFastTargetsAreDiscoveredQuickly() throws Exception {
        Target one = target("192.0.2.60");
        Target two = target("192.0.2.61");
        Target three = target("192.0.2.62");
        DiscoveryService.SocketProbe probe = (address, port, ctl, runtime, deadline) ->
                new DiscoveryService.Outcome(true, true, "connection established");

        long started = System.nanoTime();
        DiscoveryService service = new DiscoveryService(1000, null, new int[]{80}, probe);
        DiscoveryResult result = service.discover(List.of(one, two, three),
                DiscoveryMode.TCP, new ScanControl());
        long elapsedMs = (System.nanoTime() - started) / 1_000_000L;

        assertEquals(3, result.alive().size());
        assertTrue(result.unresponsive().isEmpty());
        assertTrue(elapsedMs < 5_000L, "fast probes must not wait for the deadline: " + elapsedMs);
    }

    @Test
    void allUnresponsiveTargetsAreReportedAsUnresponsive() throws Exception {
        Target one = target("192.0.2.70");
        Target two = target("192.0.2.71");
        DiscoveryService.SocketProbe probe = (address, port, ctl, runtime, deadline) ->
                new DiscoveryService.Outcome(false, true, "timeout");

        DiscoveryService service = new DiscoveryService(1000, null, new int[]{80}, probe);
        DiscoveryResult result = service.discover(List.of(one, two), DiscoveryMode.TCP,
                new ScanControl());

        assertEquals(0, result.alive().size());
        assertEquals(2, result.unresponsive().size());
        assertTrue(result.unchecked().isEmpty());
    }

    @Test
    void noWorkerStartsAnotherProbeAfterTermination() throws Exception {
        Target blocked = target("192.0.2.80");
        ScanControl control = new ScanControl();
        CountDownLatch probeStarted = new CountDownLatch(1);
        AtomicInteger probes = new AtomicInteger();
        AtomicBoolean interrupted = new AtomicBoolean();

        DiscoveryService.SocketProbe probe = (address, port, ctl, runtime, deadline) -> {
            probes.incrementAndGet();
            probeStarted.countDown();
            try {
                Thread.sleep(30_000L);
            } catch (InterruptedException e) {
                interrupted.set(true);
                Thread.currentThread().interrupt();
                throw e;
            }
            return new DiscoveryService.Outcome(false, true, "timeout");
        };

        Thread canceller = new Thread(() -> {
            try {
                if (probeStarted.await(5, TimeUnit.SECONDS)) {
                    control.cancel();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, "nps-test-discovery-cancel");
        canceller.start();

        DiscoveryService service = new DiscoveryService(5000, null,
                new int[]{80, 443, 8080}, probe);
        DiscoveryResult result = service.discover(List.of(blocked), DiscoveryMode.TCP, control);
        canceller.join(5_000L);

        int afterReturn = probes.get();
        assertTrue(interrupted.get(), "the blocked worker must be interrupted");
        assertTrue(result.isUnchecked(blocked.address()));
        assertFalse(discoveryThreadAlive(), "no discovery worker may stay alive");
        // A cancelled worker cannot start the next probe: the port loop stops on
        // interruption before the next socket is created.
        assertEquals(1, afterReturn, "no further probe may start after cancellation");
    }
}
