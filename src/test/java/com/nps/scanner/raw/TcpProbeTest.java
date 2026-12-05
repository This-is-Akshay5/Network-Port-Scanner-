package com.nps.scanner.raw;

import com.nps.models.ScanTechnique;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.util.MacAddress;

import java.net.Inet4Address;
import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the packet NPS actually sends. Every assertion reads the built frame's
 * bytes, so a regression that changes the flag byte (for example turning XMAS
 * back into FIN) fails here.
 */
class TcpProbeTest {

    private static final int SRC_PORT = 47_123;
    private static final int DST_PORT = 443;
    private static final int SEQUENCE = 0x1234_5678;

    private static EthernetPacket build(ScanTechnique technique) throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName("192.0.2.10");
        Inet4Address dst = (Inet4Address) InetAddress.getByName("198.51.100.20");
        return TcpProbe.build(TcpProbe.flagsFor(technique),
                MacAddress.getByName("02:00:00:00:00:01"),
                MacAddress.getByName("02:00:00:00:00:02"),
                src, dst, SRC_PORT, DST_PORT, SEQUENCE, 0, (short) 0x4321);
    }

    private static byte[] flagsByte(ScanTechnique technique) throws Exception {
        byte[] raw = build(technique).getRawData();
        byte[] flags = new byte[]{raw[14 + 20 + 13]};
        return flags;
    }

    @Test
    void synProbeCarriesOnlySyn() throws Exception {
        assertArrayEquals(new byte[]{0x02}, flagsByte(ScanTechnique.TCP_SYN));
        assertEquals("S", TcpProbe.flagsFor(ScanTechnique.TCP_SYN).text());
    }

    @Test
    void ackProbeCarriesOnlyAck() throws Exception {
        assertArrayEquals(new byte[]{0x10}, flagsByte(ScanTechnique.TCP_ACK));
        assertEquals("A", TcpProbe.flagsFor(ScanTechnique.TCP_ACK).text());
    }

    @Test
    void finProbeCarriesOnlyFin() throws Exception {
        assertArrayEquals(new byte[]{0x01}, flagsByte(ScanTechnique.TCP_FIN));
        assertEquals("F", TcpProbe.flagsFor(ScanTechnique.TCP_FIN).text());
    }

    @Test
    void nullProbeCarriesNoFlags() throws Exception {
        assertArrayEquals(new byte[]{0x00}, flagsByte(ScanTechnique.TCP_NULL));
        assertEquals("-", TcpProbe.flagsFor(ScanTechnique.TCP_NULL).text());
    }

    @Test
    void xmasProbeCarriesFinPshAndUrg() throws Exception {
        TcpProbe.Flags flags = TcpProbe.flagsFor(ScanTechnique.TCP_XMAS);
        assertTrue(flags.fin(), "XMAS must set FIN");
        assertTrue(flags.psh(), "XMAS must set PSH");
        assertTrue(flags.urg(), "XMAS must set URG");
        assertFalse(flags.syn());
        assertFalse(flags.ack());
        assertFalse(flags.rst());
        assertEquals(0x29, flags.mask(), "FIN+PSH+URG must be 0x29");
        assertArrayEquals(new byte[]{0x29}, flagsByte(ScanTechnique.TCP_XMAS),
                "an XMAS probe must not degrade into a FIN probe");
    }

    @Test
    void portsAddressesAndSequenceAreCorrect() throws Exception {
        EthernetPacket ethernet = build(ScanTechnique.TCP_SYN);
        byte[] raw = ethernet.getRawData();
        int ip = 14;
        int tcp = ip + 20;

        assertEquals(SRC_PORT, ((raw[tcp] & 0xFF) << 8) | (raw[tcp + 1] & 0xFF));
        assertEquals(DST_PORT, ((raw[tcp + 2] & 0xFF) << 8) | (raw[tcp + 3] & 0xFF));

        IpV4Packet ipPacket = ethernet.get(IpV4Packet.class);
        assertNotNull(ipPacket);
        assertEquals("192.0.2.10", ipPacket.getHeader().getSrcAddr().getHostAddress());
        assertEquals("198.51.100.20", ipPacket.getHeader().getDstAddr().getHostAddress());

        TcpPacket tcpPacket = ethernet.get(TcpPacket.class);
        assertNotNull(tcpPacket);
        assertEquals(SEQUENCE, tcpPacket.getHeader().getSequenceNumber());
        assertEquals(0, tcpPacket.getHeader().getAcknowledgmentNumber());
        assertEquals(0, tcpPacket.getPayload().getRawData().length);

        assertEquals("02:00:00:00:00:01", ethernet.getHeader().getSrcAddr().toString());
        assertEquals("02:00:00:00:00:02", ethernet.getHeader().getDstAddr().toString());
    }

    @Test
    void headerAndPacketLengthsAreCorrect() throws Exception {
        byte[] raw = build(ScanTechnique.TCP_NULL).getRawData();
        int ip = 14;
        int ihl = (raw[ip] & 0x0F) * 4;
        int totalLength = ((raw[ip + 2] & 0xFF) << 8) | (raw[ip + 3] & 0xFF);
        int tcpOffset = ip + ihl;
        int dataOffset = (raw[tcpOffset + 12] >> 4) & 0x0F;

        assertEquals(20, ihl, "IPv4 header length must be 20 bytes");
        assertEquals(40, totalLength, "IPv4 total length must be 20 + 20");
        assertEquals(5, dataOffset, "TCP data offset must be 5 words (20 bytes)");
        assertTrue(raw.length >= 60, "Ethernet frames are padded to 64 bytes on the wire");
        assertEquals(0x0800, ((raw[12] & 0xFF) << 8) | (raw[13] & 0xFF));
    }

    @Test
    void ipv4AndTcpChecksumsAreValid() throws Exception {
        for (ScanTechnique technique : new ScanTechnique[]{
                ScanTechnique.TCP_SYN, ScanTechnique.TCP_ACK, ScanTechnique.TCP_FIN,
                ScanTechnique.TCP_NULL, ScanTechnique.TCP_XMAS}) {
            byte[] raw = build(technique).getRawData();
            int ip = 14;
            int ihl = (raw[ip] & 0x0F) * 4;
            int totalLength = ((raw[ip + 2] & 0xFF) << 8) | (raw[ip + 3] & 0xFF);
            int tcp = ip + ihl;
            int tcpLength = totalLength - ihl;

            assertEquals(0xFFFF, onesComplement(raw, ip, ihl, null),
                    "IPv4 header checksum must verify for " + technique);
            assertEquals(0xFFFF, onesComplement(raw, tcp, tcpLength,
                            pseudoHeader(raw, ip, tcpLength)),
                    "TCP checksum must verify for " + technique);
        }
    }

    private static byte[] pseudoHeader(byte[] raw, int ip, int tcpLength) {
        byte[] pseudo = new byte[12];
        System.arraycopy(raw, ip + 12, pseudo, 0, 8); // src + dst addresses
        pseudo[8] = 0;
        pseudo[9] = 6; // TCP
        pseudo[10] = (byte) (tcpLength >> 8);
        pseudo[11] = (byte) tcpLength;
        return pseudo;
    }

    /** Returns 0xFFFF when the ones-complement checksum over the data is valid. */
    private static int onesComplement(byte[] data, int offset, int length, byte[] prefix) {
        long sum = 0;
        if (prefix != null) {
            for (int i = 0; i < prefix.length; i += 2) {
                sum += ((prefix[i] & 0xFF) << 8) | (prefix[i + 1] & 0xFF);
            }
        }
        for (int i = 0; i + 1 < length; i += 2) {
            sum += ((data[offset + i] & 0xFF) << 8) | (data[offset + i + 1] & 0xFF);
        }
        if (length % 2 == 1) {
            sum += (data[offset + length - 1] & 0xFF) << 8;
        }
        while ((sum >> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return (int) sum;
    }

    @Test
    void socketTechniquesAreRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> TcpProbe.flagsFor(ScanTechnique.TCP_CONNECT));
        assertThrows(IllegalArgumentException.class, () -> TcpProbe.flagsFor(ScanTechnique.UDP));
    }

    @Test
    void invalidPortsAreRejected() throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName("192.0.2.10");
        Inet4Address dst = (Inet4Address) InetAddress.getByName("198.51.100.20");
        MacAddress mac = MacAddress.getByName("02:00:00:00:00:01");
        assertThrows(IllegalArgumentException.class, () -> TcpProbe.build(
                TcpProbe.flagsFor(ScanTechnique.TCP_SYN), mac, mac, src, dst, 0, 80, 1, 0, (short) 1));
        assertThrows(IllegalArgumentException.class, () -> TcpProbe.build(
                TcpProbe.flagsFor(ScanTechnique.TCP_SYN), mac, mac, src, dst, 1000, 70_000, 1, 0,
                (short) 1));
    }
}
