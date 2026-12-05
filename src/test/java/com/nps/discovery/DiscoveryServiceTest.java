package com.nps.discovery;

import com.nps.exceptions.CapabilityException;
import com.nps.models.DiscoveryMode;
import com.nps.models.Target;
import com.nps.scanner.ScanControl;
import com.nps.scanner.raw.RawBackendStatus;
import com.nps.scanner.raw.RawScanner;
import com.nps.support.TestServers;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.ServerSocket;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DiscoveryServiceTest {

    private static Target loopback() throws Exception {
        return Target.of(InetAddress.getByName("127.0.0.1"));
    }

    @Test
    void noPingModeScansEverySuppliedTarget() throws Exception {
        DiscoveryService service = new DiscoveryService(500, null);
        DiscoveryResult result = service.discover(java.util.List.of(loopback()),
                DiscoveryMode.NONE, new ScanControl());
        assertTrue(result.isAlive(loopback()));
        assertTrue(result.evidenceFor(loopback().address()).contains("-Pn"));
        assertTrue(result.limitations().isEmpty());
    }

    @Test
    void pingDiscoversLoopback() throws Exception {
        DiscoveryService service = new DiscoveryService(500, null);
        DiscoveryResult result = service.discover(java.util.List.of(loopback()),
                DiscoveryMode.PING, new ScanControl());
        assertTrue(result.isAlive(loopback()), "loopback must answer reachability probes");
        assertTrue(result.unresponsive().isEmpty());
    }

    @Test
    void tcpDiscoveryTreatsRefusalAsLife() throws Exception {
        int closed = TestServers.freeTcpPort();
        DiscoveryService service = new DiscoveryService(400, null, new int[]{closed});
        DiscoveryResult result = service.discover(java.util.List.of(loopback()),
                DiscoveryMode.TCP, new ScanControl());
        assertTrue(result.isAlive(loopback()),
                "a refused TCP connection still proves the host responded");
        assertTrue(result.evidenceFor(loopback().address()).contains("TCP"));
    }

    @Test
    void tcpDiscoveryFindsOpenPort() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            DiscoveryService service = new DiscoveryService(400, null,
                    new int[]{server.getLocalPort()});
            DiscoveryResult result = service.discover(java.util.List.of(loopback()),
                    DiscoveryMode.TCP, new ScanControl());
            assertTrue(result.isAlive(loopback()));
            assertTrue(result.evidenceFor(loopback().address()).contains("established"));
        }
    }

    @Test
    void reportsLimitationsForPingMode() throws Exception {
        DiscoveryService service = new DiscoveryService(300, null);
        DiscoveryResult result = service.discover(java.util.List.of(loopback()),
                DiscoveryMode.PING, new ScanControl());
        assertFalse(result.limitations().isEmpty());
        assertTrue(result.limitations().stream()
                .anyMatch(line -> line.contains("--no-ping")));
    }

    @Test
    void arpModeFailsWithPrerequisiteWhenUnprivileged() throws Exception {
        RawBackendStatus status = RawScanner.probe(null);
        if (status.available()) {
            return; // privileged environment; ARP discovery is exercised on a live segment
        }
        DiscoveryService service = new DiscoveryService(400, null);
        CapabilityException error = assertThrows(CapabilityException.class,
                () -> service.discover(java.util.List.of(loopback()), DiscoveryMode.ARP,
                        new ScanControl()));
        assertFalse(error.prerequisite().isBlank());
        assertTrue(error.getMessage().contains("ARP"));
    }

    @Test
    void cancelledDiscoveryTerminatesPromptly() throws Exception {
        ScanControl control = new ScanControl();
        control.cancel();
        DiscoveryService service = new DiscoveryService(300, null);
        long start = System.nanoTime();
        DiscoveryResult result = service.discover(java.util.List.of(loopback()),
                DiscoveryMode.PING, control);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertTrue(elapsedMs < 2000, "cancelled discovery must not wait for timeouts");
        assertEquals(0, result.alive().size());
    }
}
