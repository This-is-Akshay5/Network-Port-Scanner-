package com.nps.scanner.udp;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Deterministic, non-destructive UDP probe payloads for common services.
 *
 * <p>Every payload is a read-only discovery query. NPS never sends destructive
 * datagrams, never requests routing tables and never attempts authentication:
 * <ul>
 *   <li>DNS: standard recursive query for the root NS record (RFC 1035 wire format)</li>
 *   <li>NTP: 48-byte client mode request (RFC 5905)</li>
 *   <li>SSDP: M-SEARCH discovery request (UPnP)</li>
 *   <li>mDNS: DNS wire-format PTR query for {@code _services._dns-sd._udp.local}</li>
 *   <li>everything else: a single zero byte</li>
 * </ul>
 *
 * <p>RIP is deliberately not probed: a RIP request asks for a routing table, which
 * discloses network topology and is not a benign reachability test.
 */
public final class UdpPayloads {

    public static final String SSDP_PROBE = "M-SEARCH * HTTP/1.1\r\n"
            + "HOST: 239.255.255.250:1900\r\n"
            + "MAN: \"ssdp:discover\"\r\n"
            + "MX: 1\r\n"
            + "ST: upnp:rootdevice\r\n"
            + "\r\n";

    /** Service enumeration name queried over mDNS (RFC 6763 section 9). */
    public static final String MDNS_SERVICE_ENUMERATION = "_services._dns-sd._udp.local";

    private UdpPayloads() {
    }

    public static byte[] payloadFor(int port) {
        return switch (port) {
            case 53 -> dnsQuery();
            case 123 -> ntpRequest();
            case 1900 -> SSDP_PROBE.getBytes(StandardCharsets.US_ASCII);
            case 5353 -> mdnsQuery();
            default -> new byte[]{0x00};
        };
    }

    public static boolean isServiceProbe(int port) {
        return port == 53 || port == 123 || port == 1900 || port == 5353;
    }

    /** Human readable probe description used in scan evidence. */
    public static String describeProbe(int port) {
        return switch (port) {
            case 53 -> "DNS standard query (root NS)";
            case 123 -> "NTP client request";
            case 1900 -> "SSDP M-SEARCH";
            case 5353 -> "mDNS PTR query for " + MDNS_SERVICE_ENUMERATION;
            default -> "single zero byte";
        };
    }

    /** Minimal DNS query for the root NS record with a random transaction id. */
    static byte[] dnsQuery() {
        int id = ThreadLocalRandom.current().nextInt(0xFFFF + 1);
        return new byte[]{
                (byte) (id >> 8), (byte) id,
                0x01, 0x00, // standard query, recursion desired
                0x00, 0x01, // qdcount
                0x00, 0x00, // ancount
                0x00, 0x00, // nscount
                0x00, 0x00, // arcount
                0x00,       // root name
                0x00, 0x02, // NS
                0x00, 0x01  // IN
        };
    }

    /** 48-byte NTPv4 client request. */
    static byte[] ntpRequest() {
        byte[] packet = new byte[48];
        packet[0] = 0x23; // LI=0, VN=4, Mode=3 (client)
        return packet;
    }

    /**
     * DNS wire-format mDNS PTR query for the service enumeration name.
     *
     * <p>Sent as a standard query with QDCOUNT=1 and no answers, so it is a valid
     * query (a bare hostname string is not).
     */
    public static byte[] mdnsQuery() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0); // transaction id 0 (mDNS)
        out.write(0);
        out.write(0); // flags: standard query
        out.write(0);
        out.write(0);
        out.write(1); // qdcount = 1
        for (int i = 0; i < 6; i++) {
            out.write(0); // ancount, nscount, arcount
        }
        writeName(out, MDNS_SERVICE_ENUMERATION);
        out.write(0); // QTYPE high
        out.write(12); // QTYPE = PTR
        out.write(0); // QCLASS high
        out.write(1); // QCLASS = IN
        return out.toByteArray();
    }

    /** Encodes a dotted name as length-prefixed DNS labels terminated by 0. */
    static void writeName(ByteArrayOutputStream out, String name) {
        String normalized = name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
        for (String label : normalized.split("\\.")) {
            if (label.isEmpty()) {
                continue;
            }
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            if (bytes.length > 63) {
                throw new IllegalArgumentException("DNS label too long: " + label);
            }
            out.write(bytes.length);
            out.writeBytes(bytes);
        }
        out.write(0);
    }

    /** Utility used by tests to verify payload composition. */
    public static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }
}
