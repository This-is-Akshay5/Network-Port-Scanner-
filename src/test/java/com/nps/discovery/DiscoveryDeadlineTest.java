package com.nps.discovery;

import com.nps.models.DiscoveryMode;
import com.nps.models.Target;
import com.nps.scanner.ScanControl;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.Socket;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The overall discovery deadline must stop the phase, not just time out one
 * future: the scan control expires, the registered sockets close, pending
 * futures are cancelled, the worker cannot start another probe, the target is
 * classified as unchecked (never as an unresponsive host), and the executor
 * termination stays bounded.
 *
 * <p>The blocking TCP connect is a deterministic controlled fixture: the
 * production probe path, socket registry, future cancellation and executor
 * shutdown all run unchanged, and only the operating-system connect is replaced
 * by a latch that blocks until it is interrupted. No public host is contacted.
 */
class DiscoveryDeadlineTest {

    private static Target loopback() throws Exception {
        return Target.of(InetAddress.getByName("127.0.0.1"));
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
    void deadlineExpiresClosesResourcesCancelsWorkersAndLeavesTargetsUnchecked() throws Exception {
        Target target = loopback();
        ScanControl control = new ScanControl();
        control.setDeadline(Duration.ofMillis(1000));

        // A real registered resource: an unconnected socket, exactly the kind the
        // production TCP probe registers with the control.
        Socket registered = new Socket();
        CountDownLatch probeStarted = new CountDownLatch(1);
        CountDownLatch blockForever = new CountDownLatch(1);
        AtomicInteger probes = new AtomicInteger();
        AtomicBoolean interrupted = new AtomicBoolean();

        DiscoveryService.SocketProbe blockingProbe =
                (address, port, ctl, runtime, deadlineNanos) -> {
                    probes.incrementAndGet();
                    ScanControl.Registration registration = ctl.register(registered);
                    probeStarted.countDown();
                    try {
                        blockForever.await(); // blocked "TCP connect"
                        return new DiscoveryService.Outcome(false, true, "unreachable");
                    } catch (InterruptedException e) {
                        interrupted.set(true);
                        throw e;
                    } finally {
                        registration.close();
                    }
                };

        // Three ports are pending; after the deadline the worker must never
        // start the second or third probe.
        DiscoveryService service = new DiscoveryService(5000, null, new int[]{80, 443, 8080},
                blockingProbe);
        AtomicReference<DiscoveryResult> result = new AtomicReference<>();
        AtomicReference<Throwable> failure = new AtomicReference<>();
        long started = System.nanoTime();
        Thread caller = new Thread(() -> {
            try {
                result.set(service.discover(List.of(target), DiscoveryMode.TCP, control));
            } catch (Throwable t) {
                failure.set(t);
            }
        }, "nps-test-discovery-deadline");
        caller.start();
        assertTrue(probeStarted.await(5, TimeUnit.SECONDS),
                "the deterministic fixture must start its blocked probe");
        caller.join(15_000L);
        long elapsedMs = (System.nanoTime() - started) / 1_000_000L;

        assertNull(failure.get(), "discovery must not fail on its deadline");
        assertNotNull(result.get(), "discovery must return after its own deadline");
        assertTrue(elapsedMs < 15_000L, "the deadline must bound discovery: " + elapsedMs + " ms");
        assertEquals(1, probes.get(),
                "no worker may start another probe after the discovery deadline");
        assertTrue(interrupted.get(), "the blocked worker must be cancelled, not left running");
        assertTrue(registered.isClosed(), "the registered socket must be closed");
        assertTrue(control.isExpired(), "the discovery deadline must expire the scan control");
        assertFalse(control.isCancelled(), "a deadline expiry is not a user cancellation");
        assertTrue(result.get().isUnchecked(target.address()),
                "an unattempted target must be unchecked");
        assertFalse(result.get().wasChecked(target.address()));
        assertFalse(result.get().unresponsive().contains(target.address()),
                "a deadline is not proof that the host is offline");
        assertTrue(result.get().evidenceFor(target.address()).contains("deadline"),
                result.get().evidenceFor(target.address()));
        assertFalse(discoveryThreadAlive(),
                "executor termination must be bounded; a discovery worker is still alive");
    }

    @Test
    void cancelledDiscoveryClosesTheBlockedSocketAndIsNotUnresponsive() throws Exception {
        Target target = loopback();
        ScanControl control = new ScanControl();
        Socket registered = new Socket();
        CountDownLatch probeStarted = new CountDownLatch(1);
        CountDownLatch blockForever = new CountDownLatch(1);
        AtomicBoolean interrupted = new AtomicBoolean();

        DiscoveryService.SocketProbe blockingProbe =
                (address, port, ctl, runtime, deadlineNanos) -> {
                    ScanControl.Registration registration = ctl.register(registered);
                    probeStarted.countDown();
                    try {
                        blockForever.await();
                        return new DiscoveryService.Outcome(false, true, "unreachable");
                    } catch (InterruptedException e) {
                        interrupted.set(true);
                        throw e;
                    } finally {
                        registration.close();
                    }
                };

        DiscoveryService service = new DiscoveryService(5000, null, new int[]{80}, blockingProbe);
        AtomicReference<DiscoveryResult> result = new AtomicReference<>();
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread caller = new Thread(() -> {
            try {
                result.set(service.discover(List.of(target), DiscoveryMode.TCP, control));
            } catch (Throwable t) {
                failure.set(t);
            }
        }, "nps-test-discovery-cancel");
        caller.start();
        assertTrue(probeStarted.await(5, TimeUnit.SECONDS));
        control.cancel(); // the user cancels while connect() is blocked
        caller.join(15_000L);

        assertNull(failure.get());
        assertNotNull(result.get());
        assertTrue(interrupted.get());
        assertTrue(registered.isClosed(), "cancellation must close the blocked socket");
        assertTrue(control.isCancelled());
        assertTrue(result.get().isUnchecked(target.address()));
        assertFalse(result.get().unresponsive().contains(target.address()),
                "a cancelled probe must not be reported as an offline host");
        assertFalse(discoveryThreadAlive());
    }
}
