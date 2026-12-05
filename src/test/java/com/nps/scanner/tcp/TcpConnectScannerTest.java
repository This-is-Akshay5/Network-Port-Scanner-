package com.nps.scanner.tcp;

import com.nps.models.PortState;
import com.nps.models.Target;
import com.nps.scanner.ProbeOutcome;
import com.nps.support.TestServers;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.NoRouteToHostException;
import java.net.PortUnreachableException;
import java.net.ServerSocket;
import java.net.SocketException;
import java.net.SocketTimeoutException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TcpConnectScannerTest {

    private final TcpConnectScanner scanner = new TcpConnectScanner(500);

    private static Target loopback() throws IOException {
        return Target.of(InetAddress.getByName("127.0.0.1"));
    }

    @Test
    void detectsOpenPort() throws IOException {
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            ProbeOutcome outcome = scanner.scan(loopback(), server.getLocalPort());
            assertEquals(PortState.OPEN, outcome.state());
            assertTrue(outcome.evidence().contains("handshake"));
            assertNotNull(outcome.confidence());
            assertTrue(outcome.durationMs() >= 0);
        }
    }

    @Test
    void detectsClosedPort() throws IOException {
        int port = TestServers.freeTcpPort();
        ProbeOutcome outcome = scanner.scan(loopback(), port);
        assertEquals(PortState.CLOSED, outcome.state());
        assertTrue(outcome.evidence().toLowerCase().contains("refused")
                || outcome.evidence().toLowerCase().contains("reset"));
    }

    @Test
    void detectsOpenPortOverIpv6() throws Exception {
        InetAddress address;
        try {
            address = InetAddress.getByName("::1");
        } catch (IOException e) {
            Assumptions.abort("IPv6 loopback unavailable");
            return;
        }
        try (ServerSocket server = new ServerSocket(0, 50, address)) {
            ProbeOutcome outcome = scanner.scan(Target.of(address), server.getLocalPort());
            assertEquals(PortState.OPEN, outcome.state());
        } catch (IOException e) {
            Assumptions.abort("cannot bind IPv6 loopback: " + e.getMessage());
        }
    }

    @Test
    void classifiesTimeoutAsFiltered() throws IOException {
        ProbeOutcome outcome = TcpConnectScanner.classifyFailure(loopback(), 80,
                new SocketTimeoutException("connect timed out"), 500, 500);
        assertEquals(PortState.FILTERED, outcome.state());
        assertTrue(outcome.evidence().contains("timeout"));
    }

    @Test
    void classifiesRefusedAsClosed() throws IOException {
        ProbeOutcome outcome = TcpConnectScanner.classifyFailure(loopback(), 80,
                new ConnectException("Connection refused"), 2, 500);
        assertEquals(PortState.CLOSED, outcome.state());
    }

    @Test
    void classifiesConnectTimeoutMessageAsFiltered() throws IOException {
        ProbeOutcome outcome = TcpConnectScanner.classifyFailure(loopback(), 80,
                new ConnectException("Connection timed out"), 2, 500);
        assertEquals(PortState.FILTERED, outcome.state());
    }

    @Test
    void classifiesNoRouteAsError() throws IOException {
        ProbeOutcome outcome = TcpConnectScanner.classifyFailure(loopback(), 80,
                new NoRouteToHostException("No route to host"), 2, 500);
        assertEquals(PortState.ERROR, outcome.state());
        assertTrue(outcome.error().contains("no route"));
    }

    @Test
    void classifiesPortUnreachableAsClosed() throws IOException {
        ProbeOutcome outcome = TcpConnectScanner.classifyFailure(loopback(), 80,
                new PortUnreachableException("ICMP port unreachable"), 2, 500);
        assertEquals(PortState.CLOSED, outcome.state());
    }

    @Test
    void classifiesUnreachableNetworkAsErrorNotFiltered() throws IOException {
        ProbeOutcome outcome = TcpConnectScanner.classifyFailure(loopback(), 80,
                new SocketException("Network is unreachable"), 2, 500);
        assertEquals(PortState.ERROR, outcome.state());
    }
}
