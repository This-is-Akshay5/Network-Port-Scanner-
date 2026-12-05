package com.nps.models;

import java.net.InetAddress;
import java.util.Objects;

/**
 * A scan target: the user supplied text, the resolved address and, when the
 * target was given as a name, the hostname.
 */
public record Target(String original, String hostname, InetAddress address) {

    public Target {
        Objects.requireNonNull(address, "address");
        original = original == null || original.isBlank() ? address.getHostAddress() : original;
    }

    public static Target of(InetAddress address) {
        return new Target(address.getHostAddress(), null, address);
    }

    public static Target of(String hostname, InetAddress address) {
        return new Target(hostname, hostname, address);
    }

    public AddressFamily family() {
        return AddressFamily.of(address);
    }

    public String addressText() {
        return address.getHostAddress();
    }

    /** Address text without an IPv6 scope id, suitable for reports. */
    public String cleanAddressText() {
        String text = address.getHostAddress();
        int scope = text.indexOf('%');
        return scope >= 0 ? text.substring(0, scope) : text;
    }

    public String displayHost() {
        if (hostname != null && !hostname.isBlank() && !hostname.equals(address.getHostAddress())) {
            return hostname + " (" + cleanAddressText() + ")";
        }
        return cleanAddressText();
    }

    @Override
    public String toString() {
        return displayHost();
    }
}
