package com.nps.scanner.raw;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Only a valid Ethernet ARP frame may establish host-discovery evidence.
 * Every fixture is a synthetic frame; no capture device is needed.
 */
class ArpFrameValidationTest {

    private static byte[] ethernet(int etherType, byte[] payload) {
        byte[] frame = new byte[14 + payload.length];
        for (int i = 0; i < 6; i++) {
            frame[i] = (byte) 0xFF;              // destination: broadcast
            frame[6 + i] = (byte) (0x10 + i);     // source
        }
        frame[12] = (byte) ((etherType >> 8) & 0xFF);
        frame[13] = (byte) (etherType & 0xFF);
        System.arraycopy(payload, 0, frame, 14, payload.length);
        return frame;
    }

    private static byte[] arp(int hardwareType, int protocolType, int operation) {
        byte[] arp = new byte[28];
        arp[0] = (byte) (hardwareType >> 8);
        arp[1] = (byte) hardwareType;
        arp[2] = (byte) (protocolType >> 8);
        arp[3] = (byte) protocolType;
        arp[4] = 6;   // hardware address length
        arp[5] = 4;   // protocol address length
        arp[6] = (byte) (operation >> 8);
        arp[7] = (byte) operation;
        arp[8] = 0x00;
        arp[9] = 0x1c;
        arp[10] = 0x42;
        arp[11] = 0x00;
        arp[12] = 0x00;
        arp[13] = 0x08;
        arp[14] = (byte) 192;
        arp[15] = (byte) 168;
        arp[16] = 1;
        arp[17] = 5;   // sender IP 192.168.1.5
        arp[24] = (byte) 192;
        arp[25] = (byte) 168;
        arp[26] = 1;
        arp[27] = 1;   // target IP 192.168.1.1
        return arp;
    }

    @Test
    void validArpReplyIsAccepted() {
        byte[] frame = ethernet(PacketInspector.ETHERTYPE_ARP, arp(1, 0x0800, 2));
        Optional<int[]> parsed = PacketInspector.arpSender(frame);
        assertTrue(parsed.isPresent());
        assertEquals(2, parsed.get()[0]);
        assertEquals("192.168.1.5", PacketInspector.ipv4Text(parsed.get()[1]));
        assertEquals("192.168.1.1", PacketInspector.ipv4Text(parsed.get()[2]));
        assertEquals(14, parsed.get()[3]);
    }

    @Test
    void vlanTaggedArpIsAccepted() {
        byte[] payload = arp(1, 0x0800, 1);
        byte[] frame = new byte[18 + payload.length];
        for (int i = 0; i < 6; i++) {
            frame[i] = (byte) 0xFF;
        }
        frame[12] = (byte) 0x81;
        frame[13] = 0x00;
        frame[14] = 0x00;
        frame[15] = 0x2A;
        frame[16] = 0x08;
        frame[17] = 0x06;
        System.arraycopy(payload, 0, frame, 18, payload.length);
        Optional<int[]> parsed = PacketInspector.arpSender(frame);
        assertTrue(parsed.isPresent());
        assertEquals(18, parsed.get()[3]);
    }

    @Test
    void ipv4FrameIsNotTreatedAsArp() {
        byte[] frame = ethernet(PacketInspector.ETHERTYPE_IPV4, arp(1, 0x0800, 2));
        assertFalse(PacketInspector.arpSender(frame).isPresent(),
                "an IPv4 frame must not be parsed as ARP");
    }

    @Test
    void truncatedFrameIsRejected() {
        byte[] full = arp(1, 0x0800, 2);
        byte[] truncated = new byte[20];
        System.arraycopy(full, 0, truncated, 0, 20);
        assertFalse(PacketInspector.arpSender(ethernet(PacketInspector.ETHERTYPE_ARP, truncated))
                .isPresent());
    }

    @Test
    void wrongHardwareOrProtocolTypeIsRejected() {
        assertFalse(PacketInspector.arpSender(
                ethernet(PacketInspector.ETHERTYPE_ARP, arp(6, 0x0800, 2))).isPresent(),
                "IEEE 802 hardware type is not an Ethernet ARP frame");
        assertFalse(PacketInspector.arpSender(
                ethernet(PacketInspector.ETHERTYPE_ARP, arp(1, 0x86DD, 2))).isPresent(),
                "an IPv6 protocol type is not an IPv4 ARP frame");
    }

    @Test
    void unsupportedOperationIsRejected() {
        assertFalse(PacketInspector.arpSender(
                ethernet(PacketInspector.ETHERTYPE_ARP, arp(1, 0x0800, 3))).isPresent());
    }

    @Test
    void nullAndShortFramesAreRejected() {
        assertFalse(PacketInspector.arpSender(null).isPresent());
        assertFalse(PacketInspector.arpSender(new byte[0]).isPresent());
        assertFalse(PacketInspector.arpSender(new byte[12]).isPresent());
    }
}
