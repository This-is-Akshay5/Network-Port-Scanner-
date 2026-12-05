package com.nps.scanner.udp;

import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.Target;
import com.nps.scanner.ProbeOutcome;
import com.nps.support.TestServers;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UdpScannerTest {

    private static Target loopback() throws IOException {
        return Target.of(InetAddress.getByName("127.0.0.1"));
    }

    @Test
    void detectsResponseAsOpen() throws IOException {
        try (DatagramSocket server = TestServers.udpEchoServer()) {
            UdpScanner scanner = new UdpScanner(500, 0);
            ProbeOutcome outcome = scanner.scan(loopback(), server.getLocalPort());
            assertEquals(PortState.OPEN, outcome.state());
            assertTrue(outcome.evidence().contains("UDP response"));
            assertEquals(Confidence.MEDIUM, outcome.confidence());
        }
    }

    @Test
    void silenceIsOpenOrFilteredNeverOpenOrClosed() throws IOException {
        try (DatagramSocket server = TestServers.silentUdpServer()) {
            UdpScanner scanner = new UdpScanner(200, 0);
            ProbeOutcome outcome = scanner.scan(loopback(), server.getLocalPort());
            assertEquals(PortState.OPEN_OR_FILTERED, outcome.state());
            assertEquals(Confidence.LOW, outcome.confidence());
            assertTrue(outcome.evidence().contains("silence"));
        }
    }

    @Test
    void retriesDoNotChangeSilenceClassification() throws IOException {
        try (DatagramSocket server = TestServers.silentUdpServer()) {
            UdpScanner scanner = new UdpScanner(120, 2);
            long start = System.nanoTime();
            ProbeOutcome outcome = scanner.scan(loopback(), server.getLocalPort());
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            assertEquals(PortState.OPEN_OR_FILTERED, outcome.state());
            assertTrue(elapsedMs >= 300, "three attempts of 120 ms should take at least ~360 ms");
        }
    }

    @Test
    void closedPortIsNotReportedAsOpen() throws IOException {
        int port = TestServers.freeTcpPort();
        UdpScanner scanner = new UdpScanner(250, 0);
        ProbeOutcome outcome = scanner.scan(loopback(), port);
        // Most platforms return ICMP port unreachable (CLOSED). Where ICMP is
        // suppressed the correct answer is still uncertainty, never OPEN.
        assertNotEquals(PortState.OPEN, outcome.state());
        if (outcome.state() == PortState.CLOSED) {
            assertTrue(outcome.evidence().toLowerCase().contains("icmp"));
            assertEquals(Confidence.HIGH, outcome.confidence());
        } else {
            assertEquals(PortState.OPEN_OR_FILTERED, outcome.state());
        }
    }

    @Test
    void dnsPayloadIsWellFormed() {
        byte[] payload = UdpPayloads.payloadFor(53);
        assertEquals(17, payload.length);
        assertEquals(0x01, payload[2] & 0xFF); // standard query
        assertEquals(0x01, payload[payload.length - 1] & 0xFF); // class IN
        assertTrue(UdpPayloads.isServiceProbe(53));
        assertEquals(48, UdpPayloads.payloadFor(123).length);
        assertEquals(0x23, UdpPayloads.payloadFor(123)[0] & 0xFF);
        assertEquals(1, UdpPayloads.payloadFor(65530).length);
    }
}
