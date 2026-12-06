package com.nps.scanner.raw;

import com.nps.config.PlatformInfo;
import com.nps.exceptions.CapabilityException;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanTechnique;
import com.nps.models.Target;
import com.nps.network.DefaultRoute;
import com.nps.network.NeighborCache;
import com.nps.network.RateLimiter;
import com.nps.scanner.ProbeOutcome;
import com.nps.scanner.ScanControl;
import org.pcap4j.core.BpfProgram;
import org.pcap4j.core.NotOpenException;
import org.pcap4j.core.PcapAddress;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.namednumber.ArpHardwareType;
import org.pcap4j.packet.namednumber.ArpOperation;
import org.pcap4j.packet.namednumber.DataLinkType;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.util.MacAddress;

import java.io.Closeable;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Raw packet scanning backend built on Pcap4J/libpcap (macOS, Linux) and
 * Npcap (Windows).
 *
 * <p>This backend sends real SYN/ACK/FIN/NULL/XMAS segments and observes the
 * replies on a live capture handle. It requires libpcap/Npcap plus BPF/raw
 * capture privileges. When either is missing, {@link #probe(String)} reports the
 * exact prerequisite and {@link #open(String)} refuses to run. The backend never
 * falls back to a socket based technique.
 *
 * <p>Scope: IPv4 only, Ethernet link layer, non-loopback interfaces. IPv6 raw
 * scanning is reported as unavailable rather than approximated.
 */
public final class RawScanner implements Closeable {

    private static final int SNAPLEN = 65_535;
    private static final int READ_TIMEOUT_MS = 20;
    private static final int SEND_BATCH = 128;
    private static final int SOURCE_PORT_MIN = 40_000;
    private static final int SOURCE_PORT_MAX = 64_999;
    private static final int MAX_PORTS_PER_CALL = 65_535;

    private static final Set<Integer> SOURCE_PORTS_IN_USE = ConcurrentHashMap.newKeySet();

    private final PcapHandle handle;
    private final PcapNetworkInterface nif;
    private final Inet4Address localAddress;
    private final MacAddress localMac;
    private final int netmask;
    private final PlatformInfo platform;
    private final int sourcePort;
    private final Map<Integer, MacAddress> macCache = new ConcurrentHashMap<>();
    private volatile boolean closed;

    private RawScanner(PcapHandle handle, PcapNetworkInterface nif, Inet4Address localAddress,
                       MacAddress localMac, int netmask, PlatformInfo platform, int sourcePort) {
        this.handle = handle;
        this.nif = nif;
        this.localAddress = localAddress;
        this.localMac = localMac;
        this.netmask = netmask;
        this.platform = platform;
        this.sourcePort = sourcePort;
    }

    // ------------------------------------------------------------------
    // Capability probing
    // ------------------------------------------------------------------

    /**
     * Checks libpcap availability, interface selection and capture privileges by
     * opening and immediately closing a live handle. This is the only way to know
     * for certain whether raw scans can run.
     */
    public static RawBackendStatus probe(String preferredInterface) {
        String version;
        try {
            version = Pcaps.libVersion();
        } catch (LinkageError | RuntimeException t) {
            return RawBackendStatus.unavailable(RawBackendStatus.Kind.NATIVE_LIBRARY_MISSING,
                    "libpcap/Npcap could not be loaded: " + describe(t),
                    prerequisiteFor(null), List.of());
        }
        List<PcapNetworkInterface> devices;
        try {
            devices = Pcaps.findAllDevs();
        } catch (PcapNativeException | LinkageError | RuntimeException t) {
            return RawBackendStatus.unavailable(RawBackendStatus.Kind.NATIVE_LIBRARY_MISSING,
                    "packet capture devices could not be listed: " + describe(t),
                    prerequisiteFor(null), List.of());
        }
        if (devices == null || devices.isEmpty()) {
            return RawBackendStatus.unavailable(RawBackendStatus.Kind.INTERFACE_UNAVAILABLE,
                    "no packet capture interfaces were found", prerequisiteFor(null), List.of());
        }
        List<String> names = new ArrayList<>();
        for (PcapNetworkInterface device : devices) {
            names.add(device.getName());
        }
        PcapNetworkInterface chosen;
        try {
            chosen = selectInterface(devices, preferredInterface);
        } catch (IllegalArgumentException e) {
            return new RawBackendStatus(RawBackendStatus.Kind.INTERFACE_UNAVAILABLE, version,
                    null, e.getMessage(), prerequisiteFor(preferredInterface), names, false, false);
        }
        if (chosen == null) {
            return new RawBackendStatus(RawBackendStatus.Kind.INTERFACE_UNAVAILABLE, version,
                    null, "no usable Ethernet interface with an IPv4 address was found",
                    prerequisiteFor(null), names, false, false);
        }
        try (PcapHandle probe = chosen.openLive(SNAPLEN,
                PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS, READ_TIMEOUT_MS)) {
            if (probe.getDlt() != DataLinkType.EN10MB) {
                return new RawBackendStatus(RawBackendStatus.Kind.UNSUPPORTED_LINK_TYPE, version,
                        chosen.getName(),
                        "interface " + chosen.getName() + " uses unsupported link type "
                                + probe.getDlt(),
                        "Raw scanning requires an Ethernet interface (DLT_EN10MB).",
                        names, false, false);
            }
        } catch (PcapNativeException e) {
            String message = describe(e);
            String lower = message.toLowerCase(Locale.ROOT);
            boolean permission = lower.contains("permission") || lower.contains("permitted")
                    || lower.contains("operation not permitted") || lower.contains("access is denied");
            return new RawBackendStatus(permission
                    ? RawBackendStatus.Kind.INSUFFICIENT_PRIVILEGES
                    : RawBackendStatus.Kind.INTERFACE_UNAVAILABLE,
                    version, chosen.getName(),
                    (permission ? "packet capture permission denied on " : "cannot open ")
                            + chosen.getName() + ": " + message,
                    prerequisiteFor(chosen.getName()), names, false, false);
        }
        return RawBackendStatus.available(version, chosen.getName(),
                "capture privileges verified on " + chosen.getName(), names);
    }

    /**
     * Accurate diagnosis for a raw IPv6 target, shared by the CLI pre-check and
     * {@link #scan}. It is reported before the backend probe so the documented
     * limitation never depends on whether capture privileges happen to exist.
     */
    public static CapabilityException ipv6Unsupported(Target target) {
        return new CapabilityException(
                "raw scanning of IPv6 targets is not supported by this backend"
                        + (target == null ? "" : " (" + target.cleanAddressText() + ")")
                        + "; use --scan-type tcp-connect",
                "Raw IPv6 requires NDP-based next-hop resolution and IPv6 pseudo-header"
                        + " checksums, which this backend does not implement (TCP Connect is available).");
    }

    /**
     * Accurate diagnosis for a raw loopback target, shared by the CLI pre-check
     * and {@link #scan}.
     */
    public static CapabilityException loopbackUnsupported(Target target) {
        return new CapabilityException(
                "raw scanning is not supported on the loopback interface (no Ethernet framing); "
                        + "use --scan-type tcp-connect for "
                        + (target == null ? "127.0.0.1" : target.cleanAddressText()),
                "Loopback interfaces on macOS/Linux use DLT_NULL, not Ethernet, so this"
                        + " backend cannot send or capture raw frames there.");
    }

    public static String prerequisiteFor(String interfaceName) {
        String iface = interfaceName == null ? "<interface>" : interfaceName;
        return "macOS: grant BPF access to your user (sudo chgrp access_bpf /dev/bpf* and add the "
                + "user to the access_bpf group, then log out and back in), or run NPS with sudo.\n"
                + "Windows: install Npcap in WinPcap API-compatible mode and run the terminal as "
                + "Administrator.\n"
                + "Linux: grant CAP_NET_RAW/CAP_NET_ADMIN to the Java runtime or run as root.\n"
                + "Target interface: " + iface + ".";
    }

    private static PcapNetworkInterface selectInterface(List<PcapNetworkInterface> devices,
                                                        String preferred) {
        if (preferred != null && !preferred.isBlank()) {
            for (PcapNetworkInterface device : devices) {
                if (device.getName().equals(preferred)) {
                    if (!hasIpv4(device)) {
                        throw new IllegalArgumentException("interface " + preferred
                                + " has no IPv4 address");
                    }
                    return device;
                }
            }
            throw new IllegalArgumentException("capture interface not found: " + preferred);
        }
        PcapNetworkInterface best = null;
        int bestScore = Integer.MIN_VALUE;
        for (PcapNetworkInterface device : devices) {
            if (device.isLoopBack() || !device.isUp() || !hasIpv4(device)) {
                continue;
            }
            if (device.getLinkLayerAddresses().isEmpty()) {
                continue;
            }
            int score = 0;
            String name = device.getName().toLowerCase(Locale.ROOT);
            if (name.startsWith("en0") || name.startsWith("eth0") || name.startsWith("wlan0")) {
                score += 100;
            }
            if (device.isLocal()) {
                score += 50;
            }
            if (score > bestScore) {
                bestScore = score;
                best = device;
            }
        }
        return best;
    }

    private static boolean hasIpv4(PcapNetworkInterface device) {
        for (PcapAddress address : device.getAddresses()) {
            if (address.getAddress() instanceof Inet4Address && address.getNetmask() != null) {
                return true;
            }
        }
        return false;
    }

    private static String describe(Throwable t) {
        String message = t.getMessage();
        return message == null || message.isBlank() ? t.getClass().getSimpleName() : message.trim();
    }

    // ------------------------------------------------------------------
    // Lifecycle
    // ------------------------------------------------------------------

    /** Open a scanner, refusing to proceed when the backend is unusable. */
    public static RawScanner open(String interfaceName, int readTimeoutMs) {
        RawBackendStatus status = probe(interfaceName);
        if (!status.available()) {
            throw new CapabilityException("raw packet scanning is unavailable: " + status.detail(),
                    status.prerequisite());
        }
        try {
            PcapNetworkInterface nif = selectInterface(Pcaps.findAllDevs(), status.interfaceName());
            if (nif == null) {
                throw new CapabilityException("no usable Ethernet interface found",
                        prerequisiteFor(interfaceName));
            }
            PcapHandle handle = nif.openLive(SNAPLEN,
                    PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS,
                    Math.max(READ_TIMEOUT_MS, Math.min(readTimeoutMs, 200)));
            if (handle.getDlt() != DataLinkType.EN10MB) {
                handle.close();
                throw new CapabilityException("interface " + nif.getName()
                        + " does not use Ethernet framing (" + handle.getDlt() + ")",
                        prerequisiteFor(nif.getName()));
            }
            // Never rely on the pcap read timeout: on Linux a blocking
            // pcap_next_ex on an idle veth can wait indefinitely, which would
            // ignore every scan deadline. Non-blocking reads are bounded by
            // nextPacket below.
            try {
                handle.setBlockingMode(PcapHandle.BlockingMode.NONBLOCKING);
            } catch (NotOpenException e) {
                handle.close();
                throw new CapabilityException("capture handle closed while configuring it: "
                        + describe(e), prerequisiteFor(nif.getName()));
            }
            Inet4Address localAddress = null;
            int mask = -1;
            for (PcapAddress address : nif.getAddresses()) {
                if (address.getAddress() instanceof Inet4Address v4 && address.getNetmask() != null) {
                    localAddress = v4;
                    mask = PacketInspector.ipv4Int(address.getNetmask().getAddress());
                    break;
                }
            }
            if (localAddress == null || mask == 0) {
                handle.close();
                throw new CapabilityException("interface " + nif.getName()
                        + " has no usable IPv4 address/netmask", prerequisiteFor(nif.getName()));
            }
            if (nif.getLinkLayerAddresses().isEmpty()) {
                handle.close();
                throw new CapabilityException("interface " + nif.getName()
                        + " has no link-layer address", prerequisiteFor(nif.getName()));
            }
            MacAddress mac = MacAddress.getByAddress(nif.getLinkLayerAddresses().get(0).getAddress());
            int port = allocateSourcePort();
            return new RawScanner(handle, nif, localAddress, mac, mask, PlatformInfo.current(), port);
        } catch (PcapNativeException e) {
            throw new CapabilityException("cannot open packet capture: " + describe(e),
                    prerequisiteFor(interfaceName));
        }
    }

    private static int allocateSourcePort() {
        for (int attempt = 0; attempt < 4000; attempt++) {
            int candidate = ThreadLocalRandom.current().nextInt(SOURCE_PORT_MIN, SOURCE_PORT_MAX + 1);
            if (SOURCE_PORTS_IN_USE.add(candidate)) {
                return candidate;
            }
        }
        throw new CapabilityException("no free local source port for raw scanning", "");
    }

    public String interfaceName() {
        return nif.getName();
    }

    public Inet4Address localAddress() {
        return localAddress;
    }

    public int sourcePort() {
        return sourcePort;
    }

    public boolean ipv6Supported() {
        return false; // Raw IPv6 requires NDP + IPv6 checksums; not implemented in this backend.
    }

    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            handle.close();
        } finally {
            SOURCE_PORTS_IN_USE.remove(sourcePort);
        }
    }

    // ------------------------------------------------------------------
    // Raw scans
    // ------------------------------------------------------------------

    /**
     * Scan one IPv4 target with a raw TCP technique.
     *
     * @return one outcome per answered/probed port; ports that were never reached
     *         because of cancellation are omitted
     */
    public List<ProbeOutcome> scan(Target target, List<Integer> ports, ScanTechnique technique,
                                   int timeoutMs, int retries, RateLimiter limiter,
                                   ScanControl control) {
        return scan(target, ports, technique, timeoutMs, retries, limiter, control, null);
    }

    /**
     * Raw scan with runtime operation accounting. Each transmitted probe must
     * acquire an operation first; when the budget is exhausted the remaining
     * ports are reported explicitly and no further packet is sent.
     */
    public List<ProbeOutcome> scan(Target target, List<Integer> ports, ScanTechnique technique,
                                   int timeoutMs, int retries, RateLimiter limiter,
                                   ScanControl control,
                                   com.nps.scanner.ProbeBudget.RuntimeBudget runtime) {
        if (closed) {
            throw new CapabilityException("raw scanner is closed", "");
        }
        if (!technique.requiresRawBackend()) {
            throw new IllegalArgumentException("technique " + technique.id() + " is not a raw technique");
        }
        if (!(target.address() instanceof Inet4Address targetV4)) {
            throw ipv6Unsupported(target);
        }
        if (targetV4.isLoopbackAddress()) {
            throw loopbackUnsupported(target);
        }
        if (ports.isEmpty() || ports.size() > MAX_PORTS_PER_CALL) {
            throw new IllegalArgumentException("invalid raw port list size: " + ports.size());
        }
        int targetInt = PacketInspector.ipv4Int(targetV4.getAddress());
        MacAddress nextHop = resolveNextHop(targetV4, targetInt, Math.max(400, timeoutMs));
        if (nextHop == null) {
            List<ProbeOutcome> errors = new ArrayList<>(ports.size());
            for (int port : ports) {
                errors.add(ProbeOutcome.error(target, port, Protocol.TCP, technique,
                        "link-layer next hop could not be resolved (ARP/neighbour lookup failed)", 0));
            }
            return errors;
        }

        TcpProbe.Flags flags = TcpProbe.flagsFor(technique);

        Map<Integer, CapturedResponse> responses = new HashMap<>();
        Map<Integer, Long> sentAt = new LinkedHashMap<>();
        List<Integer> pending = new ArrayList<>(ports);

        try {
            handle.setFilter("(tcp and dst port " + sourcePort + ") or icmp",
                    BpfProgram.BpfCompileMode.OPTIMIZE);
        } catch (PcapNativeException | NotOpenException e) {
            throw new CapabilityException("cannot install capture filter: " + describe(e),
                    prerequisiteFor(nif.getName()));
        }

        int attempts = Math.max(1, retries + 1);
        for (int attempt = 0; attempt < attempts && !pending.isEmpty(); attempt++) {
            if (control.isCancelled()) {
                break;
            }
            boolean budgetExhausted = false;
            try {
                int sent = 0;
                for (int port : pending) {
                    if (control.isCancelled() || control.isExpired()) {
                        break;
                    }
                    control.checkpoint();
                    limiter.acquire();
                    // The rate-limiter wait can outlive the control; never send
                    // a packet after cancellation/expiry.
                    control.checkpoint();
                    if (runtime != null && !runtime.tryAcquire("raw-probe")) {
                        budgetExhausted = true;
                        break;
                    }
                    sendProbe(targetV4, nextHop, port, flags);
                    sentAt.put(port, System.nanoTime());
                    if (++sent % SEND_BATCH == 0) {
                        drainUntil(System.nanoTime() + 2_000_000L, targetInt, technique, responses);
                    }
                }
                long lastSend = sentAt.values().stream().mapToLong(Long::longValue).max()
                        .orElse(System.nanoTime());
                drainUntil(lastSend + timeoutMs * 1_000_000L, targetInt, technique, responses);
                if (budgetExhausted) {
                    break;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (PcapNativeException | NotOpenException e) {
                throw new CapabilityException("raw packet I/O failed: " + describe(e),
                        prerequisiteFor(nif.getName()));
            }
            List<Integer> stillPending = new ArrayList<>();
            for (int port : pending) {
                if (!responses.containsKey(port)) {
                    stillPending.add(port);
                }
            }
            pending = stillPending;
        }

        long now = System.nanoTime();
        List<ProbeOutcome> outcomes = new ArrayList<>(ports.size());
        for (int port : ports) {
            Long sent = sentAt.get(port);
            if (sent == null) {
                // Cancelled or budget-exhausted before transmission: never
                // report this as a timeout that was actually observed.
                outcomes.add(ProbeOutcome.error(target, port, Protocol.TCP, technique,
                        "probe not sent: " + (control.isCancelled() ? "scan cancelled"
                                : control.isExpired() ? "scan deadline reached"
                                : "network-operation budget exhausted"), 0));
                continue;
            }
            CapturedResponse response = responses.get(port);
            long durationMs = response != null
                    ? Math.max(0, (response.atNanos - sent) / 1_000_000L)
                    : timeoutMs;
            if (response != null) {
                outcomes.add(new ProbeOutcome(target, port, Protocol.TCP, technique, response.state,
                        response.evidence, RawClassifier.confidenceFor(technique, response.state),
                        durationMs, null));
            } else {
                PortState state = RawClassifier.forTimeout(technique);
                String evidence = RawClassifier.evidenceFor(technique, state);
                if (technique == ScanTechnique.TCP_SYN) {
                    evidence = evidence + " after " + attempts + " attempt(s)";
                }
                outcomes.add(new ProbeOutcome(target, port, Protocol.TCP, technique, state, evidence,
                        RawClassifier.confidenceFor(technique, state), durationMs, null));
            }
        }
        return outcomes;
    }

    private record CapturedResponse(PortState state, String evidence, long atNanos) {
    }

    private void sendProbe(Inet4Address target, MacAddress nextHop, int port,
                           TcpProbe.Flags flags)
            throws PcapNativeException, NotOpenException {
        short identification = (short) ThreadLocalRandom.current().nextInt(0xFFFF);
        handle.sendPacket(TcpProbe.build(flags, localMac, nextHop, localAddress, target,
                sourcePort, port, sequenceFor(port), 0, identification));
    }

    private static int sequenceFor(int port) {
        // Unique, deterministic per port so retries keep the same sequence base.
        return 0x4E500000 ^ (port * 0x01000193);
    }

    private void drainUntil(long deadlineNanos, int targetInt, ScanTechnique technique,
                            Map<Integer, CapturedResponse> responses) {
        while (System.nanoTime() < deadlineNanos) {
            if (Thread.currentThread().isInterrupted()) {
                return;
            }
            Packet packet;
            try {
                packet = nextPacket(deadlineNanos);
            } catch (NotOpenException e) {
                return;
            }
            if (packet == null) {
                return;
            }
            inspect(packet.getRawData(), targetInt, technique, responses, System.nanoTime());
        }
    }

    /**
     * Reads one packet from the non-blocking capture handle, waiting no longer
     * than the deadline. A pcap read timeout alone is not trusted: on Linux an
     * idle live capture has been observed blocking in pcap_next_ex forever, so
     * the deadline is enforced here with bounded polling. Returns {@code null}
     * at the deadline or on interruption.
     */
    private Packet nextPacket(long deadlineNanos) throws NotOpenException {
        while (System.nanoTime() < deadlineNanos) {
            Packet packet = handle.getNextPacket();
            if (packet != null) {
                return packet;
            }
            try {
                Thread.sleep(1L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
        return null;
    }

    private void inspect(byte[] raw, int targetInt, ScanTechnique technique,
                         Map<Integer, CapturedResponse> responses, long atNanos) {
        Optional<PacketInspector.TcpSegment> tcp = PacketInspector.tcp(raw);
        if (tcp.isPresent()) {
            PacketInspector.TcpSegment segment = tcp.get();
            if (segment.dstPort() != sourcePort || segment.srcIp() != targetInt) {
                return;
            }
            PortState state = RawClassifier.forTcpResponse(technique, segment.syn(),
                    segment.ack(), segment.rst());
            if (state != null) {
                String evidence = RawClassifier.evidenceFor(technique, state)
                        + " [flags=" + segment.flagText() + ", from "
                        + PacketInspector.ipv4Text(segment.srcIp()) + "]";
                responses.putIfAbsent(segment.srcPort(),
                        new CapturedResponse(state, evidence, atNanos));
            }
            return;
        }
        Optional<PacketInspector.IcmpError> icmp = PacketInspector.icmpError(raw);
        if (icmp.isPresent()) {
            PacketInspector.IcmpError error = icmp.get();
            if (error.quotedProtocol() != PacketInspector.PROTOCOL_TCP) {
                return;
            }
            if (error.quotedDstIp() != targetInt || error.quotedSrcPort() != sourcePort) {
                return;
            }
            int port = error.quotedDstPort();
            PortState state = RawClassifier.forIcmpError(technique, error.type(), error.code());
            String evidence = "ICMP type " + error.type() + " code " + error.code()
                    + " quoting probe for port " + port;
            responses.putIfAbsent(port, new CapturedResponse(state, evidence, atNanos));
        }
    }

    // ------------------------------------------------------------------
    // ARP
    // ------------------------------------------------------------------

    private MacAddress resolveNextHop(Inet4Address target, int targetInt, int timeoutMs) {
        boolean onLink = (targetInt & netmask) == (PacketInspector.ipv4Int(localAddress.getAddress()) & netmask);
        Inet4Address nextHop = target;
        if (!onLink) {
            Optional<InetAddress> gateway = DefaultRoute.ipv4Gateway(platform);
            if (gateway.isEmpty() || !(gateway.get() instanceof Inet4Address gatewayV4)) {
                return null;
            }
            nextHop = gatewayV4;
        }
        MacAddress cached = macCache.get(PacketInspector.ipv4Int(nextHop.getAddress()));
        if (cached != null) {
            return cached;
        }
        MacAddress resolved = arpResolve(nextHop, timeoutMs);
        if (resolved == null) {
            byte[] fromCache = NeighborCache.lookupMac(nextHop, platform);
            if (fromCache != null && fromCache.length == 6) {
                resolved = MacAddress.getByAddress(fromCache);
            }
        }
        if (resolved != null) {
            macCache.put(PacketInspector.ipv4Int(nextHop.getAddress()), resolved);
        }
        return resolved;
    }

    /** Active ARP resolution through the capture handle. */
    public MacAddress arpResolve(Inet4Address address, int timeoutMs) {
        int targetInt = PacketInspector.ipv4Int(address.getAddress());
        try {
            handle.setFilter("arp", BpfProgram.BpfCompileMode.OPTIMIZE);
            ArpPacket.Builder arp = new ArpPacket.Builder()
                    .hardwareType(ArpHardwareType.ETHERNET)
                    .protocolType(EtherType.IPV4)
                    .hardwareAddrLength((byte) 6)
                    .protocolAddrLength((byte) 4)
                    .operation(ArpOperation.REQUEST)
                    .srcHardwareAddr(localMac)
                    .srcProtocolAddr(localAddress)
                    .dstHardwareAddr(MacAddress.ETHER_BROADCAST_ADDRESS)
                    .dstProtocolAddr(address);
            EthernetPacket.Builder ethernet = new EthernetPacket.Builder()
                    .srcAddr(localMac)
                    .dstAddr(MacAddress.ETHER_BROADCAST_ADDRESS)
                    .type(EtherType.ARP)
                    .payloadBuilder(arp)
                    .paddingAtBuild(true);
            handle.sendPacket(ethernet.build());
            long deadline = System.nanoTime() + Math.max(200, timeoutMs) * 1_000_000L;
            while (System.nanoTime() < deadline) {
                Packet packet;
                try {
                    packet = nextPacket(deadline);
                } catch (NotOpenException e) {
                    return null;
                }
                if (packet == null) {
                    break;
                }
                byte[] raw = packet.getRawData();
                Optional<int[]> parsed = PacketInspector.arpSender(raw);
                if (parsed.isEmpty()) {
                    continue;
                }
                int[] values = parsed.get();
                if (values[0] != 2) { // ARP reply
                    continue;
                }
                if (values[1] != targetInt) {
                    continue;
                }
                int offset = values[3];
                if (raw.length < offset + 14) {
                    continue;
                }
                byte[] mac = new byte[6];
                System.arraycopy(raw, offset + 8, mac, 0, 6);
                return MacAddress.getByAddress(mac);
            }
        } catch (PcapNativeException | NotOpenException e) {
            return null;
        }
        return null;
    }

    /**
     * ARP sweep of IPv4 candidates on the local segment.
     *
     * @return addresses that answered an ARP request
     */
    public Set<InetAddress> arpSweep(Collection<Inet4Address> candidates, int timeoutMs) {
        return arpSweep(candidates, timeoutMs, null, null);
    }

    /**
     * ARP sweep bounded by the scan lifecycle: no request is sent after
     * cancellation or expiry, each probe reserves a discovery operation, and the
     * capture is bounded by the remaining scan deadline instead of a fresh timeout.
     */
    public Set<InetAddress> arpSweep(Collection<Inet4Address> candidates, int timeoutMs,
                                     ScanControl control,
                                     com.nps.scanner.ProbeBudget.RuntimeBudget runtime) {
        Set<InetAddress> alive = new LinkedHashSet<>();
        if (closed) {
            return alive;
        }
        if (control != null && control.remainingMillis() != Long.MAX_VALUE) {
            timeoutMs = (int) Math.max(1L, Math.min((long) timeoutMs, control.remainingMillis()));
        }
        if (candidates.isEmpty()) {
            return alive;
        }
        try {
            handle.setFilter("arp", BpfProgram.BpfCompileMode.OPTIMIZE);
            Set<Integer> awaited = new HashSet<>();
            for (Inet4Address candidate : candidates) {
                if (control != null && (control.isCancelled() || control.isExpired())) {
                    break;
                }
                if (runtime != null && !runtime.tryAcquire("discovery-arp")) {
                    break;
                }
                awaited.add(PacketInspector.ipv4Int(candidate.getAddress()));
                ArpPacket.Builder arp = new ArpPacket.Builder()
                        .hardwareType(ArpHardwareType.ETHERNET)
                        .protocolType(EtherType.IPV4)
                        .hardwareAddrLength((byte) 6)
                        .protocolAddrLength((byte) 4)
                        .operation(ArpOperation.REQUEST)
                        .srcHardwareAddr(localMac)
                        .srcProtocolAddr(localAddress)
                        .dstHardwareAddr(MacAddress.ETHER_BROADCAST_ADDRESS)
                        .dstProtocolAddr(candidate);
                handle.sendPacket(new EthernetPacket.Builder()
                        .srcAddr(localMac)
                        .dstAddr(MacAddress.ETHER_BROADCAST_ADDRESS)
                        .type(EtherType.ARP)
                        .payloadBuilder(arp)
                        .paddingAtBuild(true)
                        .build());
            }
            long deadline = System.nanoTime() + Math.max(300, timeoutMs) * 1_000_000L;
            while (System.nanoTime() < deadline) {
                if (control != null && (control.isCancelled() || control.isExpired())) {
                    break;
                }
                Packet packet;
                try {
                    packet = nextPacket(deadline);
                } catch (NotOpenException e) {
                    break;
                }
                if (packet == null) {
                    break;
                }
                byte[] raw = packet.getRawData();
                Optional<int[]> parsed = PacketInspector.arpSender(raw);
                if (parsed.isEmpty() || parsed.get()[0] != 2) {
                    continue;
                }
                int senderIp = parsed.get()[1];
                if (awaited.contains(senderIp)) {
                    try {
                        alive.add(InetAddress.getByAddress(intToBytes(senderIp)));
                    } catch (java.net.UnknownHostException ignored) {
                        // 4-byte address can never be unknown; defensive only.
                    }
                }
            }
        } catch (PcapNativeException | NotOpenException e) {
            // Return what was observed so far; callers report discovery limitations.
        }
        return alive;
    }

    private static byte[] intToBytes(int value) {
        return new byte[]{(byte) (value >>> 24), (byte) (value >>> 16),
                (byte) (value >>> 8), (byte) value};
    }
}
