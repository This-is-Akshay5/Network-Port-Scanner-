package com.nps.detection;

import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.Target;
import com.nps.scanner.ScanControl;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A service probe blocked in a read must unwind when the scan is cancelled. */
class ServiceDetectorCancellationTest {

    @Test
    void cancellationClosesAProbeBlockedInARead() throws Exception {
        CountDownLatch accepted = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try (ServerSocket server = new ServerSocket(0)) {
            Thread acceptor = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    accepted.countDown();
                    release.await(10, TimeUnit.SECONDS);
                } catch (Exception ignored) {
                    // The test controls the server lifecycle.
                }
            });
            acceptor.setDaemon(true);
            acceptor.start();
            ScanControl control = new ScanControl();
            ServiceDetector detector = new ServiceDetector(5_000, 5_000);
            Target target = Target.of(InetAddress.getByName("127.0.0.1"));
            Thread probe = new Thread(() -> detector.detect(target, server.getLocalPort(),
                    Protocol.TCP, PortState.OPEN, control, null));
            probe.setDaemon(true);
            probe.start();
            assertTrue(accepted.await(5, TimeUnit.SECONDS), "the probe must connect");
            long start = System.nanoTime();
            control.cancel();
            probe.join(5_000L);
            release.countDown();
            long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
            assertFalse(probe.isAlive(), "cancellation must close the blocked probe socket");
            assertTrue(elapsedMs < 3_000L, "the blocked read must unwind promptly: " + elapsedMs);
        }
    }
}
