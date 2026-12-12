package com.nps.scanner.raw;

import java.util.Optional;

/**
 * Minimal, allocation-conscious Ethernet/IPv4/TCP/ICMP inspector.
 *
 * <p>Frames are parsed by hand so that truncated ICMP quotations (which are
 * common) cannot break packet decoding, and so the interpretation can be unit
 * tested with synthetic frames. Only DLT_EN10MB frames are accepted; VLAN tags
 * are handled for a single 802.1Q tag.
 */
public final class PacketInspector {

    public static final int ETHERTYPE_IPV4 = 0x0800;
    public static final int ETHERTYPE_ARP = 0x0806;
    public static final int ETHERTYPE_VLAN = 0x8100;

    public static final int PROTOCOL_ICMP = 1;
    public static final int PROTOCOL_TCP = 6;
    public static final int PROTOCOL_UDP = 17;

    private PacketInspector() {
    }

    public record TcpSegment(int srcIp, int dstIp, int srcPort, int dstPort,
                             boolean syn, boolean ack, boolean rst, boolean fin,
                             boolean psh, boolean urg, int payloadLength) {

        public String flagText() {
            return RawClassifier.flags(syn, ack, rst, fin, psh, urg);
        }
    }

    public record IcmpError(int type, int code, int quotedProtocol, int quotedSrcIp,
                            int quotedDstIp, int quotedSrcPort, int quotedDstPort) {
    }

    public static Optional<int[]> ipv4Header(byte[] frame, int offset) {
        if (frame == null || frame.length < offset + 20) {
            return Optional.empty();
        }
        int version = (frame[offset] >> 4) & 0x0F;
        if (version != 4) {
            return Optional.empty();
        }
        int ihl = (frame[offset] & 0x0F) * 4;
        if (ihl < 20 || frame.length < offset + ihl) {
            return Optional.empty();
        }
        int totalLength = ((frame[offset + 2] & 0xFF) << 8) | (frame[offset + 3] & 0xFF);
        return Optional.of(new int[]{offset, ihl, totalLength, frame[offset + 9] & 0xFF});
    }

    public static int l3Offset(byte[] frame) {
        if (frame == null || frame.length < 14) {
            return -1;
        }
        int etherType = ((frame[12] & 0xFF) << 8) | (frame[13] & 0xFF);
        if (etherType == ETHERTYPE_VLAN) {
            if (frame.length < 18) {
                return -1;
            }
            etherType = ((frame[16] & 0xFF) << 8) | (frame[17] & 0xFF);
            return etherType == ETHERTYPE_IPV4 ? 18 : -1;
        }
        return etherType == ETHERTYPE_IPV4 ? 14 : -1;
    }

    public static int etherType(byte[] frame) {
        if (frame == null || frame.length < 14) {
            return -1;
        }
        return ((frame[12] & 0xFF) << 8) | (frame[13] & 0xFF);
    }

    public static Optional<TcpSegment> tcp(byte[] frame) {
        int l3 = l3Offset(frame);
        if (l3 < 0) {
            return Optional.empty();
        }
        Optional<int[]> header = ipv4Header(frame, l3);
        if (header.isEmpty()) {
            return Optional.empty();
        }
        int[] ip = header.get();
        if (ip[3] != PROTOCOL_TCP) {
            return Optional.empty();
        }
        int tcpOffset = ip[0] + ip[1];
        if (frame.length < tcpOffset + 20) {
            return Optional.empty();
        }
        int srcIp = readInt(frame, ip[0] + 12);
        int dstIp = readInt(frame, ip[0] + 16);
        int srcPort = readShort(frame, tcpOffset);
        int dstPort = readShort(frame, tcpOffset + 2);
        int dataOffset = (frame[tcpOffset + 12] >> 4) & 0x0F;
        int headerLength = dataOffset * 4;
        int flags = frame[tcpOffset + 13] & 0xFF;
        int ipEnd = ip[2] > 0 ? Math.min(frame.length, ip[0] + ip[2]) : frame.length;
        int payload = Math.max(0, ipEnd - tcpOffset - headerLength);
        return Optional.of(new TcpSegment(srcIp, dstIp, srcPort, dstPort,
                (flags & 0x02) != 0, (flags & 0x10) != 0, (flags & 0x04) != 0,
                (flags & 0x01) != 0, (flags & 0x08) != 0, (flags & 0x20) != 0, payload));
    }

    public static Optional<IcmpError> icmpError(byte[] frame) {
        int l3 = l3Offset(frame);
        if (l3 < 0) {
            return Optional.empty();
        }
        Optional<int[]> header = ipv4Header(frame, l3);
        if (header.isEmpty()) {
            return Optional.empty();
        }
        int[] ip = header.get();
        if (ip[3] != PROTOCOL_ICMP) {
            return Optional.empty();
        }
        int icmpOffset = ip[0] + ip[1];
        if (frame.length < icmpOffset + 8) {
            return Optional.empty();
        }
        int type = frame[icmpOffset] & 0xFF;
        int code = frame[icmpOffset + 1] & 0xFF;
        int quotedOffset = icmpOffset + 8;
        Optional<int[]> quoted = ipv4Header(frame, quotedOffset);
        if (quoted.isEmpty()) {
            return Optional.empty();
        }
        int[] quotedIp = quoted.get();
        int quotedSrc = readInt(frame, quotedOffset + 12);
        int quotedDst = readInt(frame, quotedOffset + 16);
        int transportOffset = quotedOffset + quotedIp[1];
        if (frame.length < transportOffset + 4) {
            return Optional.empty();
        }
        int quotedSrcPort = readShort(frame, transportOffset);
        int quotedDstPort = readShort(frame, transportOffset + 2);
        if (quotedDstPort == 0) {
            return Optional.empty();
        }
        return Optional.of(new IcmpError(type, code, quotedIp[3], quotedSrc, quotedDst,
                quotedSrcPort, quotedDstPort));
    }

    /**
     * Validates an Ethernet ARP frame and returns
     * {@code [operation, senderIp, targetIp, arpOffset]}.
     *
     * <p>Only a real ARP frame over Ethernet/IPv4 is accepted: the Ethernet type
     * must be 0x0806 (also behind one 802.1Q tag), the hardware type must be
     * Ethernet, the protocol type must be IPv4, the address lengths must be 6 and
     * 4, and the operation must be a request or a reply. Anything else, including
     * a truncated frame, is rejected so unrelated traffic can never establish a
     * host-discovery result.
     */
    public static Optional<int[]> arpSender(byte[] frame) {
        if (frame == null) {
            return Optional.empty();
        }
        int offset = -1;
        int type = etherType(frame);
        if (type == ETHERTYPE_ARP) {
            offset = 14;
        } else if (type == ETHERTYPE_VLAN && frame.length >= 18) {
            int inner = ((frame[16] & 0xFF) << 8) | (frame[17] & 0xFF);
            offset = inner == ETHERTYPE_ARP ? 18 : -1;
        }
        if (offset < 0 || frame.length < offset + 28) {
            return Optional.empty();
        }
        int hardwareType = readShort(frame, offset);
        int protocolType = readShort(frame, offset + 2);
        int hardwareLength = frame[offset + 4] & 0xFF;
        int protocolLength = frame[offset + 5] & 0xFF;
        int operation = readShort(frame, offset + 6);
        if (hardwareType != 1 || protocolType != ETHERTYPE_IPV4
                || hardwareLength != 6 || protocolLength != 4
                || (operation != 1 && operation != 2)) {
            return Optional.empty();
        }
        int senderIp = readInt(frame, offset + 14);
        int targetIp = readInt(frame, offset + 24);
        return Optional.of(new int[]{operation, senderIp, targetIp, offset});
    }

    public static int readInt(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 24) | ((data[offset + 1] & 0xFF) << 16)
                | ((data[offset + 2] & 0xFF) << 8) | (data[offset + 3] & 0xFF);
    }

    public static int readShort(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    public static String ipv4Text(int raw) {
        return ((raw >>> 24) & 0xFF) + "." + ((raw >>> 16) & 0xFF) + "."
                + ((raw >>> 8) & 0xFF) + "." + (raw & 0xFF);
    }

    public static int ipv4Int(byte[] address) {
        return ((address[0] & 0xFF) << 24) | ((address[1] & 0xFF) << 16)
                | ((address[2] & 0xFF) << 8) | (address[3] & 0xFF);
    }
}
