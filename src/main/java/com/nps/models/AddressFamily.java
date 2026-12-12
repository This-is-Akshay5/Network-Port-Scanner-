package com.nps.models;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Locale;

public enum AddressFamily {
    IPV4("inet"),
    IPV6("inet6");

    private final String id;

    AddressFamily(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }

    public static AddressFamily of(InetAddress address) {
        if (address instanceof Inet4Address) {
            return IPV4;
        }
        if (address instanceof Inet6Address) {
            return IPV6;
        }
        return address.getAddress().length == 4 ? IPV4 : IPV6;
    }

    public static AddressFamily parse(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("address family is required");
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "ipv4", "4", "inet" -> IPV4;
            case "ipv6", "6", "inet6" -> IPV6;
            default -> throw new IllegalArgumentException("unknown address family: " + raw);
        };
    }
}
