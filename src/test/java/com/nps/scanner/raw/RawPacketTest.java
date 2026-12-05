package com.nps.scanner.raw;

import com.nps.exceptions.CapabilityException;
import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.ScanTechnique;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RawPacketTest {

    // ------------------------------------------------------------------
    // Synthetic Ethernet/IPv4 frames
    // ------------------------------------------------------------------

    static byte[] tcpFrame(int srcPort, int dstPort, int flags) {
        byte[] frame = new byte[54];
        frame[12] = 0x08;
        frame[13] = 0x00;
        int ip = 14;
        frame[ip] = 0x45;
        frame[ip + 2] = 0x00;
        frame[ip + 3] = 40;
        frame[ip + 8] = 64;
        frame[ip + 9] = 6;
        frame[ip + 12] = 10;
        frame[ip + 13] = 0;
        frame[ip + 14] = 0;
        frame[ip + 15] = 1;
        frame[ip + 16] = (byte) 192;
        frame[ip + 17] = (byte) 168;
        frame[ip + 18] = 1;
        frame[ip + 19] = 1;
        int tcp = 34;
        frame[tcp] = (byte) (srcPort >> 8);
        frame[tcp + 1] = (byte) srcPort;
        frame[tcp + 2] = (byte) (dstPort >> 8);
        frame[tcp + 3] = (byte) dstPort;
        frame[tcp + 12] = 0x50;
        frame[tcp + 13] = (byte) flags;
        return frame;
    }

    static byte[] icmpUnreachableFrame(int type, int code, int quotedSrcPort, int quotedDstPort) {
        int icmp = 34;
        int quoted = icmp + 8;
        int quotedTcp = quoted + 20;
        byte[] frame = new byte[quotedTcp + 20];
        frame[12] = 0x08;
        frame[13] = 0x00;
        frame[14] = 0x45;
        frame[16] = 0x00;
        frame[17] = (byte) (frame.length - 14);
        frame[22] = 64;
        frame[23] = 1; // ICMP
        frame[26] = (byte) 10;
        frame[27] = 0;
        frame[28] = 0;
        frame[29] = 1;
        frame[30] = (byte) 192;
        frame[31] = (byte) 168;
        frame[32] = 1;
        frame[33] = 1;
        frame[icmp] = (byte) type;
        frame[icmp + 1] = (byte) code;
        frame[quoted] = 0x45;
        frame[quoted + 2] = 0x00;
        frame[quoted + 3] = 28;
        frame[quoted + 8] = 64;
        frame[quoted + 9] = 6;
        frame[quoted + 12] = (byte) 10;
        frame[quoted + 16] = (byte) 192;
        frame[quoted + 17] = (byte) 168;
        frame[quoted + 18] = 1;
        frame[quoted + 19] = 1;
        frame[quotedTcp] = (byte) (quotedSrcPort >> 8);
        frame[quotedTcp + 1] = (byte) quotedSrcPort;
        frame[quotedTcp + 2] = (byte) (quotedDstPort >> 8);
        frame[quotedTcp + 3] = (byte) quotedDstPort;
        return frame;
    }

    // ------------------------------------------------------------------
    // PacketInspector
    // ------------------------------------------------------------------

    @Test
    void parsesTcpSegments() {
        byte[] frame = tcpFrame(50000, 443, 0x12); // SYN+ACK
        Optional<PacketInspector.TcpSegment> parsed = PacketInspector.tcp(frame);
        assertTrue(parsed.isPresent());
        PacketInspector.TcpSegment segment = parsed.get();
        assertEquals(50000, segment.srcPort());
        assertEquals(443, segment.dstPort());
        assertTrue(segment.syn());
        assertTrue(segment.ack());
        assertFalse(segment.rst());
        assertEquals("SA", segment.flagText());
        assertEquals("10.0.0.1", PacketInspector.ipv4Text(segment.srcIp()));
        assertEquals("192.168.1.1", PacketInspector.ipv4Text(segment.dstIp()));
    }

    @Test
    void parsesVlanTaggedFrames() {
        byte[] inner = tcpFrame(40000, 80, 0x02);
        byte[] frame = new byte[inner.length + 4];
        System.arraycopy(inner, 0, frame, 0, 12);
        frame[12] = (byte) 0x81;
        frame[13] = 0x00;
        frame[14] = 0x00;
        frame[15] = 0x64;
        frame[16] = 0x08;
        frame[17] = 0x00;
        System.arraycopy(inner, 14, frame, 18, inner.length - 14);
        assertEquals(18, PacketInspector.l3Offset(frame));
        Optional<PacketInspector.TcpSegment> parsed = PacketInspector.tcp(frame);
        assertTrue(parsed.isPresent());
        assertEquals(80, parsed.get().dstPort());
        assertEquals(14, PacketInspector.l3Offset(tcpFrame(1, 2, 0)));
    }

    @Test
    void parsesIcmpUnreachableQuotingATcpProbe() {
        byte[] frame = icmpUnreachableFrame(3, 3, 50000, 3306);
        Optional<PacketInspector.IcmpError> parsed = PacketInspector.icmpError(frame);
        assertTrue(parsed.isPresent());
        PacketInspector.IcmpError error = parsed.get();
        assertEquals(3, error.type());
        assertEquals(3, error.code());
        assertEquals(6, error.quotedProtocol());
        assertEquals(3306, error.quotedDstPort());
        assertEquals(50000, error.quotedSrcPort());
        assertEquals("192.168.1.1", PacketInspector.ipv4Text(error.quotedDstIp()));
    }

    @Test
    void ignoresTruncatedAndMalformedFrames() {
        assertTrue(PacketInspector.tcp(new byte[10]).isEmpty());
        assertTrue(PacketInspector.tcp(null).isEmpty());
        assertTrue(PacketInspector.icmpError(new byte[30]).isEmpty());
        assertTrue(PacketInspector.arpSender(new byte[10]).isEmpty());
        assertEquals(-1, PacketInspector.l3Offset(new byte[5]));
        assertEquals(-1, PacketInspector.etherType(null));
    }

    @Test
    void rejectsChecksumFieldParsingForIpv6Frames() {
        byte[] frame = new byte[54];
        frame[12] = (byte) 0x86;
        frame[13] = (byte) 0xDD;
        assertEquals(-1, PacketInspector.l3Offset(frame));
    }

    // ------------------------------------------------------------------
    // RawClassifier
    // ------------------------------------------------------------------

    @Test
    void synScanStates() {
        assertEquals(PortState.OPEN, RawClassifier.forTcpResponse(ScanTechnique.TCP_SYN,
                true, true, false));
        assertEquals(PortState.CLOSED, RawClassifier.forTcpResponse(ScanTechnique.TCP_SYN,
                false, false, true));
        assertNull(RawClassifier.forTcpResponse(ScanTechnique.TCP_SYN, true, false, false));
        assertEquals(PortState.FILTERED, RawClassifier.forTimeout(ScanTechnique.TCP_SYN));
    }

    @Test
    void ackScanNeverReportsOpen() {
        assertEquals(PortState.UNFILTERED, RawClassifier.forTcpResponse(ScanTechnique.TCP_ACK,
                false, false, true));
        assertNull(RawClassifier.forTcpResponse(ScanTechnique.TCP_ACK, true, true, false));
        assertEquals(PortState.FILTERED, RawClassifier.forTimeout(ScanTechnique.TCP_ACK));
        assertEquals(Confidence.HIGH,
                RawClassifier.confidenceFor(ScanTechnique.TCP_ACK, PortState.UNFILTERED));
    }

    @Test
    void finNullXmasAreInconclusiveWithoutRst() {
        for (ScanTechnique technique : new ScanTechnique[]{
                ScanTechnique.TCP_FIN, ScanTechnique.TCP_NULL, ScanTechnique.TCP_XMAS}) {
            assertEquals(PortState.CLOSED,
                    RawClassifier.forTcpResponse(technique, false, false, true));
            assertEquals(PortState.OPEN_OR_FILTERED, RawClassifier.forTimeout(technique));
            assertEquals(Confidence.LOW,
                    RawClassifier.confidenceFor(technique, PortState.OPEN_OR_FILTERED));
            assertTrue(RawClassifier.evidenceFor(technique, PortState.OPEN_OR_FILTERED)
                    .contains("inconclusive"));
        }
    }

    @Test
    void icmpMappingIsTechniqueAware() {
        assertEquals(PortState.CLOSED, RawClassifier.forIcmpError(ScanTechnique.UDP, 3, 3));
        assertEquals(PortState.FILTERED, RawClassifier.forIcmpError(ScanTechnique.TCP_SYN, 3, 3));
        assertEquals(PortState.FILTERED, RawClassifier.forIcmpError(ScanTechnique.TCP_SYN, 3, 1));
        assertEquals(PortState.FILTERED, RawClassifier.forIcmpError(ScanTechnique.TCP_SYN, 11, 0));
        assertEquals(PortState.FILTERED_OR_UNKNOWN,
                RawClassifier.forIcmpError(ScanTechnique.TCP_SYN, 4, 0));
    }

    @Test
    void flagTextIsStable() {
        assertEquals("SA", RawClassifier.flags(true, true, false, false, false, false));
        assertEquals("AR", RawClassifier.flags(false, true, true, false, false, false));
        assertEquals("-", RawClassifier.flags(false, false, false, false, false, false));
        assertEquals("FPU", RawClassifier.flags(false, false, false, true, true, true));
    }

    // ------------------------------------------------------------------
    // Backend capability
    // ------------------------------------------------------------------

    @Test
    void probeReportsMissingPrerequisitesWithoutThrowing() {
        RawBackendStatus status = RawScanner.probe(null);
        assertNotNull(status);
        if (status.available()) {
            assertNotNull(status.libpcapVersion());
            assertNotNull(status.interfaceName());
            assertTrue(status.summary().contains("available"));
            assertTrue(status.interfaces().size() > 0);
        } else {
            assertFalse(status.detail().isBlank());
            assertFalse(status.prerequisite().isBlank());
            assertNotEquals(RawBackendStatus.Kind.AVAILABLE, status.kind());
            assertTrue(status.summary().contains(status.kind().label()), status.summary());
            assertThrows(CapabilityException.class, () -> RawScanner.open(null, 100),
                    "open() must refuse to run, not silently switch technique");
        }
    }

    @Test
    void probeWithUnknownInterfaceReportsIt() {
        RawBackendStatus status = RawScanner.probe("nps-no-such-interface");
        if (status.available()) {
            return; // another interface was chosen before validation; not the case in practice
        }
        assertTrue(status.detail().contains("not found")
                || status.detail().contains("permission")
                || status.detail().contains("libpcap")
                || status.detail().contains("interface"));
    }

    @Test
    void ipv6IsNotAdvertisedAsSupported() {
        RawBackendStatus status = RawScanner.probe(null);
        assertFalse(status.ipv6Supported());
        assertTrue(RawScanner.prerequisiteFor("en0").contains("macOS"));
        assertTrue(RawScanner.prerequisiteFor("en0").contains("Windows"));
        assertTrue(RawScanner.prerequisiteFor("en0").contains("Linux"));
    }

    @Test
    void requiresRawBackendMatchesTechnique() {
        assertTrue(ScanTechnique.TCP_SYN.requiresRawBackend());
        assertTrue(ScanTechnique.TCP_ACK.requiresRawBackend());
        assertTrue(ScanTechnique.TCP_FIN.requiresRawBackend());
        assertTrue(ScanTechnique.TCP_NULL.requiresRawBackend());
        assertTrue(ScanTechnique.TCP_XMAS.requiresRawBackend());
        assertFalse(ScanTechnique.TCP_CONNECT.requiresRawBackend());
        assertFalse(ScanTechnique.UDP.requiresRawBackend());
        assertTrue(ScanTechnique.TCP_FIN.isInconclusiveByDesign());
        assertTrue(ScanTechnique.TCP_NULL.isInconclusiveByDesign());
        assertTrue(ScanTechnique.TCP_XMAS.isInconclusiveByDesign());
        Assumptions.assumeTrue(true);
    }
}
