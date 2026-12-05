package com.nps.scanner.raw;

import com.nps.models.ScanTechnique;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV4Rfc791Tos;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;
import org.pcap4j.util.MacAddress;

import java.net.Inet4Address;
import java.util.List;

/**
 * Builds the outgoing Ethernet/IPv4/TCP probe for a raw scan technique.
 *
 * <p>Each technique has an explicit flag set. Nothing is inferred from a shared
 * boolean, so a NULL probe has no flags and an XMAS probe has exactly FIN, PSH
 * and URG. The builder is pure (no capture handle required), which makes the
 * outgoing packet directly testable.
 */
public final class TcpProbe {

    public static final int WINDOW = 8192;
    public static final int DATA_OFFSET_WORDS = 5;
    public static final int IP_HEADER_BYTES = 20;
    public static final int TCP_HEADER_BYTES = 20;
    public static final int ETHERNET_HEADER_BYTES = 14;

    private TcpProbe() {
    }

    /** Explicit TCP control bits for one probe. */
    public record Flags(boolean syn, boolean ack, boolean rst, boolean fin, boolean psh, boolean urg) {

        public String text() {
            return RawClassifier.flags(syn, ack, rst, fin, psh, urg);
        }

        public int mask() {
            int bits = 0;
            if (fin) {
                bits |= 0x01;
            }
            if (syn) {
                bits |= 0x02;
            }
            if (rst) {
                bits |= 0x04;
            }
            if (psh) {
                bits |= 0x08;
            }
            if (ack) {
                bits |= 0x10;
            }
            if (urg) {
                bits |= 0x20;
            }
            return bits;
        }
    }

    /**
     * Required flags for each raw technique.
     *
     * @throws IllegalArgumentException for socket-based techniques
     */
    public static Flags flagsFor(ScanTechnique technique) {
        return switch (technique) {
            case TCP_SYN -> new Flags(true, false, false, false, false, false);
            case TCP_ACK -> new Flags(false, true, false, false, false, false);
            case TCP_FIN -> new Flags(false, false, false, true, false, false);
            case TCP_NULL -> new Flags(false, false, false, false, false, false);
            case TCP_XMAS -> new Flags(false, false, false, true, true, true);
            case TCP_CONNECT, UDP -> throw new IllegalArgumentException(
                    "technique " + technique.id() + " does not use raw TCP packets");
        };
    }

    /**
     * Builds the complete Ethernet frame for one probe.
     *
     * <p>Checksums and lengths are computed by Pcap4J from the same header values
     * that are placed on the wire, so the packet is internally consistent.
     */
    public static EthernetPacket build(Flags flags, MacAddress srcMac, MacAddress dstMac,
                                       Inet4Address srcAddr, Inet4Address dstAddr,
                                       int srcPort, int dstPort, int sequence, int acknowledgment,
                                       short identification) {
        if (flags == null) {
            throw new IllegalArgumentException("flags are required");
        }
        if (!isValidPort(srcPort) || !isValidPort(dstPort)) {
            throw new IllegalArgumentException("invalid TCP port: " + srcPort + " -> " + dstPort);
        }
        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) srcPort))
                .dstPort(TcpPort.getInstance((short) dstPort))
                .sequenceNumber(sequence)
                .acknowledgmentNumber(acknowledgment)
                .dataOffset((byte) DATA_OFFSET_WORDS)
                .reserved((byte) 0)
                .urg(flags.urg())
                .ack(flags.ack())
                .psh(flags.psh())
                .rst(flags.rst())
                .syn(flags.syn())
                .fin(flags.fin())
                .window((short) WINDOW)
                .checksum((short) 0)
                .urgentPointer((short) 0)
                .options(List.of())
                .padding(new byte[0])
                .payloadBuilder(new UnknownPacket.Builder().rawData(new byte[0]))
                .srcAddr(srcAddr)
                .dstAddr(dstAddr)
                .correctLengthAtBuild(true)
                .correctChecksumAtBuild(true);

        IpV4Packet.Builder ip = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64)
                .protocol(IpNumber.TCP)
                .srcAddr(srcAddr)
                .dstAddr(dstAddr)
                .identification(identification)
                .dontFragmentFlag(true)
                .fragmentOffset((short) 0)
                .payloadBuilder(tcp)
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true);

        return new EthernetPacket.Builder()
                .srcAddr(srcMac)
                .dstAddr(dstMac)
                .type(EtherType.IPV4)
                .payloadBuilder(ip)
                .paddingAtBuild(true)
                .build();
    }

    private static boolean isValidPort(int port) {
        return port >= 1 && port <= 65_535;
    }
}
