package com.nps.discovery;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Runtime capability report for multicast discovery (mDNS and SSDP).
 *
 * <p>The doctor must explain what the host can actually do, so this probe only
 * inspects interfaces: it never joins a group, sends a datagram or contacts a
 * target. It classifies each interface by the facts multicast membership needs
 * (up, multicast support, non-loopback, at least one address) and distinguishes:
 *
 * <ul>
 *   <li>available - at least one usable interface was found,</li>
 *   <li>no interface at all,</li>
 *   <li>no usable interface (down, loopback-only, no multicast support or no
 *       address), naming the reason.</li>
 * </ul>
 *
 * <p>A successful probe says nothing about a live answer: actual query and
 * response verification is separate (see docs/RAW_VERIFICATION.md).
 */
public final class MulticastCapability {

    private MulticastCapability() {
    }

    /** One interface as observed by the probe. */
    public record Nic(String name, boolean up, boolean multicast, boolean loopback,
                      boolean hasIpv4, boolean hasIpv6) {
    }

    /** Result of the probe. */
    public record Result(boolean available, List<String> interfaces, String detail) {

        public Result {
            interfaces = List.copyOf(interfaces);
        }
    }

    /** Probes the current runtime without sending or receiving any traffic. */
    public static Result probe() {
        List<Nic> nics = new ArrayList<>();
        try {
            for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                boolean ipv4 = false;
                boolean ipv6 = false;
                for (InetAddress address : Collections.list(nif.getInetAddresses())) {
                    ipv4 |= address instanceof Inet4Address;
                    ipv6 |= address instanceof Inet6Address;
                }
                nics.add(new Nic(nif.getName(), nif.isUp(), nif.supportsMulticast(),
                        nif.isLoopback(), ipv4, ipv6));
            }
        } catch (SocketException e) {
            return new Result(false, List.of(),
                    "cannot enumerate network interfaces: " + e.getMessage());
        }
        return classify(nics);
    }

    /** Pure classification used by the doctor and the deterministic tests. */
    static Result classify(List<Nic> nics) {
        if (nics.isEmpty()) {
            return new Result(false, List.of(),
                    "no network interfaces were found");
        }
        List<String> usable = new ArrayList<>();
        boolean anyUp = false;
        boolean anyMulticast = false;
        boolean anyAddress = false;
        for (Nic nic : nics) {
            if (!nic.up() || nic.loopback()) {
                continue;
            }
            anyUp = true;
            anyMulticast |= nic.multicast();
            anyAddress |= nic.hasIpv4() || nic.hasIpv6();
            if (nic.multicast() && (nic.hasIpv4() || nic.hasIpv6())) {
                usable.add(nic.name() + (nic.hasIpv4() && nic.hasIpv6() ? " (IPv4+IPv6)"
                        : nic.hasIpv4() ? " (IPv4)" : " (IPv6)"));
            }
        }
        if (usable.isEmpty()) {
            String reason;
            if (!anyUp) {
                reason = "no up, non-loopback interface exists";
            } else if (!anyMulticast) {
                reason = "no up, non-loopback interface reports multicast support";
            } else if (!anyAddress) {
                reason = "no up, non-loopback multicast interface has an IP address";
            } else {
                reason = "no usable multicast interface was found";
            }
            return new Result(false, List.of(), reason);
        }
        return new Result(true, usable,
                "multicast-capable interface(s): " + String.join(", ", usable));
    }
}
