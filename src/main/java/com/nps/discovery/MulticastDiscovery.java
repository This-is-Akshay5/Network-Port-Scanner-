package com.nps.discovery;

import com.nps.exceptions.CapabilityException;
import com.nps.scanner.ScanControl;
import com.nps.scanner.udp.UdpPayloads;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Genuine multicast service discovery, separate from unicast UDP port probing.
 *
 * <p>An individual target probe ({@link com.nps.scanner.udp.UdpScanner}) answers
 * "is this host's UDP port open?". Multicast discovery instead sends one query to
 * a well-known multicast group and collects replies from every listener on the
 * link. The two operations are deliberately not the same code path.
 *
 * <ul>
 *   <li><b>mDNS</b>: DNS wire-format PTR query for
 *       {@code _services._dns-sd._udp.local} sent to 224.0.0.251:5353 (and
 *       ff02::fb with the selected interface when IPv6 is available), hop limit
 *       255 as RFC 6762 requires.</li>
 *   <li><b>SSDP</b>: {@code M-SEARCH} sent to 239.255.255.250:1900 with
 *       {@code MAN: "ssdp:discover"} and a one-second {@code MX}, TTL 4.</li>
 * </ul>
 *
 * <p>Replies are validated by source port and a bounded structural parse of the
 * DNS message or SSDP response. Deduplication uses the response identity, not
 * the sender: complete mDNS response records (so several service records from
 * one responder survive) and SSDP {@code USN}+{@code ST} (so two devices behind
 * one address survive). One deadline covers every group and family; the active
 * socket is registered with the scan control and leaves its group and closes on
 * every exit path. A LOCATION URL in an SSDP reply is only validated, never
 * fetched.
 */
public final class MulticastDiscovery {

    /** Supported multicast discovery protocols. */
    public enum Protocol {
        MDNS("mdns", 5353, "224.0.0.251", "ff02::fb", 255),
        SSDP("ssdp", 1900, "239.255.255.250", null, 4);

        private final String id;
        private final int port;
        private final String ipv4Group;
        private final String ipv6Group;
        private final int ttl;

        Protocol(String id, int port, String ipv4Group, String ipv6Group, int ttl) {
            this.id = id;
            this.port = port;
            this.ipv4Group = ipv4Group;
            this.ipv6Group = ipv6Group;
            this.ttl = ttl;
        }

        public String id() {
            return id;
        }

        public int port() {
            return port;
        }

        public String ipv4Group() {
            return ipv4Group;
        }

        public String ipv6Group() {
            return ipv6Group;
        }

        public int ttl() {
            return ttl;
        }

        public static Protocol parse(String raw) {
            if (raw == null || raw.isBlank()) {
                throw new IllegalArgumentException("multicast protocol is required (mdns or ssdp)");
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case "mdns", "dns-sd", "bonjour" -> MDNS;
                case "ssdp", "upnp" -> SSDP;
                default -> throw new IllegalArgumentException(
                        "unknown multicast protocol: " + raw + " (expected mdns or ssdp)");
            };
        }
    }

    /** One validated multicast reply. */
    public record Response(InetAddress source, int port, Protocol protocol, String payload) {
    }

    /**
     * Result of one multicast discovery command: the accepted replies plus the
     * planned and actual operation counts, so the accounting is visible and a
     * bounded drop is never silent.
     */
    public record Outcome(List<Response> responses, long plannedOperations,
                          long actualOperations, long requestsSent, long responsesAccepted,
                          long responseLimit, long droppedRequests, long droppedByCount,
                          long droppedBySize, List<String> limitations) {

        public Outcome {
            responses = List.copyOf(responses);
            limitations = List.copyOf(limitations);
        }
    }

    /** mDNS messages are bounded by RFC 6762 (9000 bytes). */
    private static final int MAX_MDNS_MESSAGE = 9000;
    /** SSDP messages are bounded to keep a hostile peer from exhausting memory. */
    private static final int MAX_SSDP_MESSAGE = 8192;
    private static final int MAX_RECORDS = 64;
    private static final int MAX_NAME_JUMPS = 32;

    /** Query bytes for a protocol; exposed so tests can assert the wire format. */
    public static byte[] payload(Protocol protocol) {
        return switch (protocol) {
            case MDNS -> UdpPayloads.mdnsQuery();
            case SSDP -> UdpPayloads.SSDP_PROBE.getBytes(StandardCharsets.US_ASCII);
        };
    }

    /**
     * Decides whether a datagram is a plausible, structurally valid reply to the
     * multicast query. A correct-looking HOST header on our own request never
     * proves anything: the source port and the message shape are what is checked.
     */
    public static boolean isValidResponse(Protocol protocol, InetAddress source, int sourcePort,
                                          byte[] data, int length) {
        if (protocol == null || source == null || source.isMulticastAddress() || data == null
                || length <= 0 || length > data.length) {
            return false;
        }
        if (sourcePort != protocol.port()) {
            return false;
        }
        return switch (protocol) {
            case MDNS -> validateMdns(data, length);
            case SSDP -> validateSsdp(data, length);
        };
    }

    /**
     * Bounded mDNS response validation: header, counts, compressed names
     * (backward-only pointers with a jump limit), record lengths, supported
     * record types and message size. Malformed input can never loop forever,
     * over-allocate or throw out of discovery.
     */
    public static boolean validateMdns(byte[] data, int length) {
        if (length < 12 || length > MAX_MDNS_MESSAGE) {
            return false;
        }
        int flags = u16(data, 2);
        if ((flags & 0x8000) == 0) {
            return false; // QR clear: a query, not a response
        }
        if ((flags & 0x0200) != 0) {
            return false; // truncated message cannot be parsed reliably
        }
        int questions = u16(data, 4);
        int answers = u16(data, 6);
        int authority = u16(data, 8);
        int additional = u16(data, 10);
        if (answers < 1) {
            return false;
        }
        long total = (long) questions + answers + authority + additional;
        if (total < 1 || total > MAX_RECORDS) {
            return false;
        }
        int offset = 12;
        for (int i = 0; i < questions; i++) {
            offset = skipName(data, offset, length);
            if (offset < 0 || offset + 4 > length) {
                return false;
            }
            offset += 4;
        }
        for (int i = 0; i < total - questions; i++) {
            offset = readRecord(data, offset, length);
            if (offset < 0) {
                return false;
            }
        }
        return offset == length;
    }

    /**
     * Skips one DNS name. Compression pointers must point backwards and the
     * jump count is bounded, so a pointer loop cannot hang discovery.
     *
     * @return the offset after the name, or -1 for malformed data
     */
    private static int skipName(byte[] data, int offset, int length) {
        int pos = offset;
        int next = -1;
        int jumps = 0;
        int nameLength = 0;
        while (true) {
            if (pos < 0 || pos >= length) {
                return -1;
            }
            int label = data[pos] & 0xFF;
            if ((label & 0xC0) == 0xC0) {
                if (pos + 1 >= length) {
                    return -1;
                }
                int pointer = ((label & 0x3F) << 8) | (data[pos + 1] & 0xFF);
                if (pointer >= pos || ++jumps > MAX_NAME_JUMPS) {
                    return -1;
                }
                if (next < 0) {
                    next = pos + 2;
                }
                pos = pointer;
                continue;
            }
            if ((label & 0xC0) != 0) {
                return -1; // reserved label type
            }
            if (label == 0) {
                return next < 0 ? pos + 1 : next;
            }
            if (label > 63 || pos + 1 + label > length) {
                return -1;
            }
            nameLength += label + 1;
            if (nameLength > 255) {
                return -1;
            }
            pos += label + 1;
        }
    }

    /** @return the offset after one record, or -1 for malformed data */
    private static int readRecord(byte[] data, int offset, int length) {
        int nameEnd = skipName(data, offset, length);
        if (nameEnd < 0 || nameEnd + 10 > length) {
            return -1;
        }
        int type = u16(data, nameEnd);
        int recordLength = u16(data, nameEnd + 8);
        int recordStart = nameEnd + 10;
        int recordEnd = recordStart + recordLength;
        if (recordLength < 0 || recordEnd > length) {
            return -1;
        }
        switch (type) {
            case 1, 28, 16, 33, 47, 2, 5, 12 -> {
                // supported record types
            }
            default -> {
                return -1;
            }
        }
        if (type == 12 || type == 2 || type == 5) {
            int end = skipName(data, recordStart, length);
            if (end < 0 || end > recordEnd || end < recordStart) {
                return -1;
            }
        }
        if (type == 33) {
            if (recordLength < 7) {
                return -1;
            }
            int end = skipName(data, recordStart + 6, length);
            if (end < 0 || end > recordEnd) {
                return -1;
            }
        }
        return recordEnd;
    }

    private static int u16(byte[] data, int index) {
        if (index < 0 || index + 1 >= data.length) {
            return -1;
        }
        return ((data[index] & 0xFF) << 8) | (data[index + 1] & 0xFF);
    }

    /**
     * Bounded SSDP response validation: status line, HTTP version, header
     * syntax/length, duplicate headers, required {@code ST} and {@code USN},
     * optional {@code LOCATION} shape (never fetched) and total size.
     */
    public static boolean validateSsdp(byte[] data, int length) {
        if (length <= 0 || length > MAX_SSDP_MESSAGE) {
            return false;
        }
        String text = new String(data, 0, length, StandardCharsets.ISO_8859_1);
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == 0) {
                return false;
            }
        }
        String[] lines = text.split("\r\n", -1);
        if (lines.length < 3 || !lines[0].matches("HTTP/1\\.[01] 200( .*)?")) {
            return false;
        }
        Map<String, String> headers = new LinkedHashMap<>();
        boolean ended = false;
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty()) {
                ended = true;
                break;
            }
            if (line.length() > 1024) {
                return false;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                return false;
            }
            String name = line.substring(0, colon).trim();
            String value = line.substring(colon + 1).trim();
            if (!name.matches("[A-Za-z0-9-]+") || value.indexOf('\r') >= 0
                    || value.indexOf('\n') >= 0) {
                return false;
            }
            String key = name.toUpperCase(Locale.ROOT);
            if (headers.putIfAbsent(key, value) != null) {
                return false; // duplicate header is malformed
            }
        }
        if (!ended) {
            return false;
        }
        if (!headers.containsKey("ST") || !headers.containsKey("USN")) {
            return false;
        }
        String location = headers.get("LOCATION");
        if (location != null && (!location.startsWith("http://")
                || location.length() > 512 || !location.matches("http://[^\\s]+"))) {
            return false; // validated as untrusted text, never fetched
        }
        return true;
    }

    /**
     * Convenience wrapper that returns only the replies. The full
     * {@link Outcome} carries the operation accounting as well.
     */
    public List<Response> discover(Protocol protocol, String interfaceName, int timeoutMs,
                                    ScanControl control) {
        return discoverOutcome(protocol, interfaceName, timeoutMs, control).responses();
    }

    /**
     * Sends the multicast query on every usable group of the protocol and
     * collects replies until one global deadline elapses or the scan is cancelled.
     * The same deadline covers all groups and both address families. Every
     * request and accepted reply is charged to a {@link MulticastBudget}, and the
     * planned and actual operation counts are reported in the outcome.
     */
    public Outcome discoverOutcome(Protocol protocol, String interfaceName, int timeoutMs,
                                    ScanControl control) {
        List<String> limitations = new ArrayList<>();
        List<Response> responses = new ArrayList<>();
        if (terminal(control)) {
            limitations.add("not run: " + (control.isCancelled()
                    ? "scan cancelled before multicast discovery"
                    : "scan deadline reached before multicast discovery"));
            return new Outcome(responses, 0L, 0L, 0L, 0L, MulticastBudget.MAX_RESPONSES,
                    0L, 0L, 0L, limitations);
        }
        List<NetworkInterface> interfaces = resolveInterfaces(interfaceName);
        List<Group> targets = new ArrayList<>();
        for (NetworkInterface nif : interfaces) {
            for (InetAddress group : groups(protocol, nif)) {
                targets.add(new Group(group, nif));
            }
        }
        if (targets.isEmpty()) {
            throw new CapabilityException("multicast discovery is unavailable: the "
                    + protocol.id() + " group address could not be resolved",
                    "Check that the interface has a usable address family and supports"
                            + " multicast, then select one with --interface.");
        }
        MulticastBudget budget = new MulticastBudget(targets.size());
        int commandBudget = Math.max(250, timeoutMs);
        long deadline = System.nanoTime() + commandBudget * 1_000_000L;
        Set<String> seen = new HashSet<>();
        for (Group target : targets) {
            if (System.nanoTime() >= deadline || terminal(control)) {
                limitations.add("not queried: multicast discovery stopped before every group");
                break;
            }
            if (!budget.tryRequest()) {
                limitations.add("multicast request budget exhausted before the next group query");
                break;
            }
            collect(protocol, target.address(), target.nif(), deadline, control, budget,
                    seen, responses);
        }
        if (budget.responsesAccepted() >= MulticastBudget.MAX_RESPONSES) {
            limitations.add("multicast reply bound of " + MulticastBudget.MAX_RESPONSES
                    + " reached; later replies were dropped");
        }
        if (budget.droppedBySize() > 0) {
            limitations.add(budget.droppedBySize()
                    + " multicast reply(ies) dropped by the total size bound");
        }
        return new Outcome(responses, budget.plannedOperations(), budget.actualOperations(),
                budget.requestsSent(), budget.responsesAccepted(), MulticastBudget.MAX_RESPONSES,
                budget.droppedRequests(), budget.droppedByCount(), budget.droppedBySize(),
                limitations);
    }

    /** One group joined on one interface. */
    private record Group(InetAddress address, NetworkInterface nif) {
    }

    private void collect(Protocol protocol, InetAddress group, NetworkInterface nif,
                          long deadlineNanos, ScanControl control, MulticastBudget budget,
                          Set<String> seen, List<Response> responses) {
        MulticastSocket socket = null;
        ScanControl.Registration registration = null;
        try {
            socket = new MulticastSocket(protocol.port());
            socket.setTimeToLive(protocol.ttl());
            if (nif != null) {
                socket.setNetworkInterface(nif);
            }
            if (control != null) {
                registration = control.register(socket);
                if (registration.isClosed()) {
                    return;
                }
            }
            socket.joinGroup(new InetSocketAddress(group, protocol.port()), nif);
            byte[] query = payload(protocol);
            socket.send(new DatagramPacket(query, query.length, group, protocol.port()));
            int limit = protocol == Protocol.MDNS ? MAX_MDNS_MESSAGE : MAX_SSDP_MESSAGE;
            while (System.nanoTime() < deadlineNanos && !terminal(control)) {
                long remainingMs = Math.max(1L, (deadlineNanos - System.nanoTime()) / 1_000_000L);
                socket.setSoTimeout((int) Math.min(200L, remainingMs));
                byte[] buffer = new byte[limit];
                DatagramPacket reply = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(reply);
                } catch (SocketTimeoutException e) {
                    continue;
                }
                if (reply.getLength() > limit) {
                    continue;
                }
                if (!isValidResponse(protocol, reply.getAddress(), reply.getPort(),
                        reply.getData(), reply.getLength())) {
                    continue;
                }
                String key = responseKey(protocol, reply.getAddress(), reply.getData(),
                        reply.getLength());
                if (!seen.add(key)) {
                    continue;
                }
                if (!budget.tryAccept(reply.getLength())) {
                    if (budget.responsesAccepted() >= MulticastBudget.MAX_RESPONSES) {
                        break; // count bound reached: stop reading this group
                    }
                    continue; // size bound: keep reading until the deadline
                }
                String text = new String(reply.getData(), 0, reply.getLength(),
                        StandardCharsets.UTF_8);
                responses.add(new Response(reply.getAddress(), reply.getPort(), protocol, text));
            }
        } catch (IOException e) {
            if (terminal(control)) {
                return; // cancellation/expiry closed the active socket
            }
            throw new CapabilityException("multicast discovery over " + protocol.id()
                    + " is unavailable: " + e.getMessage(),
                    "Multicast requires a multicast-capable interface and permission to join the"
                            + " group; specify one with --interface.");
        } finally {
            if (socket != null) {
                try {
                    socket.leaveGroup(new InetSocketAddress(group, protocol.port()), nif);
                } catch (IOException ignored) {
                    // Leaving a group after close is best effort.
                }
            }
            if (registration != null) {
                registration.close();
            } else if (socket != null) {
                socket.close();
            }
        }
    }

    private static boolean terminal(ScanControl control) {
        return control != null && (control.isCancelled() || control.isExpired());
    }

    /**
     * Response identity for deduplication. mDNS hashes the complete response,
     * so distinct service records from one responder in separate packets are
     * preserved while an exact duplicate packet is collapsed. SSDP uses the
     * meaningful device identity {@code USN}+{@code ST}, so distinct devices
     * behind one address are preserved. Both are bounded by the validated size.
     */
    static String responseKey(Protocol protocol, InetAddress source, byte[] data, int length) {
        if (protocol == Protocol.MDNS) {
            return "mdns:" + source.getHostAddress() + "#" + sha256(data, length);
        }
        String text = new String(data, 0, length, StandardCharsets.ISO_8859_1);
        String usn = ssdpHeader(text, "USN");
        String st = ssdpHeader(text, "ST");
        return "ssdp:" + (usn == null ? "?" : usn) + "|" + (st == null ? "?" : st);
    }

    private static String ssdpHeader(String text, String header) {
        for (String line : text.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase(header)) {
                return line.substring(colon + 1).trim();
            }
        }
        return null;
    }

    private static String sha256(byte[] data, int length) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(
                    java.util.Arrays.copyOf(data, length));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }

    private static List<InetAddress> groups(Protocol protocol, NetworkInterface nif) {
        List<InetAddress> groups = new ArrayList<>(2);
        try {
            if (nif == null || hasFamily(nif, Inet4Address.class)) {
                groups.add(InetAddress.getByName(protocol.ipv4Group()));
            }
            if (protocol.ipv6Group() != null && nif != null
                    && hasFamily(nif, Inet6Address.class)) {
                groups.add(InetAddress.getByName(protocol.ipv6Group() + "%" + nif.getName()));
            }
        } catch (UnknownHostException e) {
            // A platform without the group address contributes no group.
        }
        return groups;
    }

    private static boolean hasFamily(NetworkInterface nif, Class<? extends InetAddress> family) {
        for (InetAddress address : Collections.list(nif.getInetAddresses())) {
            if (family.isInstance(address)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Resolves the requested interface, or enumerates every active
     * multicast-capable interface when none was named, including IPv6-capable
     * ones. It never silently drops IPv6 discovery.
     */
    private static List<NetworkInterface> resolveInterfaces(String interfaceName) {
        if (interfaceName != null && !interfaceName.isBlank()) {
            return List.of(resolveInterface(interfaceName));
        }
        List<NetworkInterface> interfaces = new ArrayList<>();
        try {
            for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (nif.isUp() && nif.supportsMulticast() && !nif.isLoopback()
                        && !Collections.list(nif.getInetAddresses()).isEmpty()) {
                    interfaces.add(nif);
                }
            }
        } catch (SocketException e) {
            throw new CapabilityException("cannot enumerate network interfaces: "
                    + e.getMessage(), "Check interface permissions and select one with --interface.");
        }
        if (interfaces.isEmpty()) {
            // Let the platform choose its default IPv4 group; IPv6 needs a scope.
            interfaces.add(null);
        }
        return interfaces;
    }

    private static NetworkInterface resolveInterface(String interfaceName) {
        try {
            NetworkInterface nif = NetworkInterface.getByName(interfaceName.trim());
            if (nif == null) {
                try {
                    nif = NetworkInterface.getByIndex(Integer.parseInt(interfaceName.trim()));
                } catch (NumberFormatException | SocketException ignored) {
                    nif = null;
                }
            }
            if (nif == null) {
                throw new CapabilityException("interface not found: " + interfaceName,
                        "List interfaces with 'nps doctor' and pass a valid --interface name.");
            }
            if (!nif.isUp() || !nif.supportsMulticast()) {
                throw new CapabilityException("interface " + nif.getName()
                        + " is down or does not support multicast",
                        "Choose a multicast-capable interface with --interface.");
            }
            return nif;
        } catch (SocketException e) {
            throw new CapabilityException("cannot inspect interface " + interfaceName + ": "
                    + e.getMessage(), "Check the interface name with 'nps doctor'.");
        }
    }
}
