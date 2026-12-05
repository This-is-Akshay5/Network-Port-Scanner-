package com.nps.discovery;

import com.nps.models.DiscoveryMode;
import com.nps.models.Target;
import com.nps.scanner.ScanControl;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Discovery must follow the scan lifecycle: a cancelled or expired scan stops
 * probing, closes its sockets and never reports an unattempted target as offline.
 * All fixtures are local and deterministic; no public network is required.
 */
class DiscoveryLifecycleTest {

    private static Target loopback() throws Exception {
        return Target.of(InetAddress.getByName("127.0.0.1"));
    }

    private static ScanControl expired() {
        ScanControl control = new ScanControl();
        control.setDeadline(Duration.ofNanos(1));
        try {
            Thread.sleep(5L);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return control;
    }

    @Test
    void cancelledDiscoveryIsNotReportedAsUnresponsive() throws Exception {
        ScanControl control = new ScanControl();
        control.cancel();
        DiscoveryService service = new DiscoveryService(300, null);
        long start = System.nanoTime();
        DiscoveryResult result = service.discover(List.of(loopback()), DiscoveryMode.PING, control);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;

        assertTrue(elapsedMs < 2000, "cancelled discovery must not wait for timeouts");
        assertEquals(0, result.alive().size());
        assertEquals(0, result.unresponsive().size(),
                "an unattempted host must not be reported as offline");
        assertTrue(result.isUnchecked(loopback().address()));
        assertFalse(result.wasChecked(loopback().address()));
        assertTrue(result.evidenceFor(loopback().address()).contains("cancelled"),
                result.evidenceFor(loopback().address()));
    }

    @Test
    void expiredDiscoveryIsNotReportedAsUnresponsive() throws Exception {
        ScanControl control = new ScanControl();
        control.setDeadline(Duration.ofNanos(1));
        Thread.sleep(5L);
        DiscoveryService service = new DiscoveryService(300, null);
        DiscoveryResult result = service.discover(List.of(loopback()), DiscoveryMode.TCP, control);

        assertEquals(0, result.alive().size());
        assertEquals(0, result.unresponsive().size(),
                "a deadline-expired host must not be reported as offline");
        assertTrue(result.isUnchecked(loopback().address()));
        assertTrue(result.evidenceFor(loopback().address()).contains("deadline"),
                result.evidenceFor(loopback().address()));
    }

    @Test
    void cancelledArpDiscoveryDoesNotAttemptCapture() throws Exception {
        ScanControl control = new ScanControl();
        control.cancel();
        DiscoveryService service = new DiscoveryService(300, null);
        // Even without capture privileges, a cancelled scan must not try to open
        // the raw backend and must not turn unattempted hosts into negatives.
        DiscoveryResult result = service.discover(List.of(loopback()), DiscoveryMode.ARP, control);

        assertEquals(0, result.alive().size());
        assertEquals(0, result.unresponsive().size());
        assertTrue(result.isUnchecked(loopback().address()));
        assertTrue(result.evidenceFor(loopback().address()).contains("cancelled"));
    }

    @Test
    void expiredDeadlineIsDetectedWithoutTheScheduler() throws Exception {
        ScanControl control = expired();
        // No timer thread ever runs: the control itself must notice expiry.
        assertTrue(control.isExpired(), "isExpired() must transition a passed deadline");
        assertTrue(control.reachedTerminal());
    }

    @Test
    void expiredControlClosesRegisteredResourcesWithoutTheScheduler() throws Exception {
        ScanControl control = new ScanControl();
        boolean[] closed = new boolean[1];
        ScanControl.Registration registration = control.register(() -> closed[0] = true);
        control.setDeadline(Duration.ofNanos(1));
        Thread.sleep(5L);
        assertTrue(control.reachedTerminal());
        assertTrue(closed[0], "observing expiry must close registered resources");
        assertTrue(registration.isClosed());
    }
}
