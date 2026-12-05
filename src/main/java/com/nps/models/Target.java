package com.nps.models;

import java.net.InetAddress;
import java.util.Objects;

/**
 * A scan target: the user supplied text, the resolved address, the hostname when
 * the target was given as a name and, optionally, a reverse (PTR) name.
 *
 * <p>The original hostname is preserved. A reverse name is only additional
 * presentation data: it never replaces a verified original hostname and it is
 * empty unless reverse DNS was requested and answered.
 */
public record Target(String original, String hostname, InetAddress address, String reverseName) {

    public Target {
        Objects.requireNonNull(address, "address");
        original = original == null || original.isBlank() ? address.getHostAddress() : original;
        reverseName = reverseName == null || reverseName.isBlank() ? null : reverseName;
    }

    /** Backward-compatible constructor without a reverse name. */
    public Target(String original, String hostname, InetAddress address) {
        this(original, hostname, address, null);
    }

    public static Target of(InetAddress address) {
        return new Target(address.getHostAddress(), null, address);
    }

    public static Target of(String hostname, InetAddress address) {
        return new Target(hostname, hostname, address);
    }

    /** The same target with an optional reverse name attached. */
    public Target withReverseName(String reverse) {
        return new Target(original, hostname, address, reverse);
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

    /** Reverse name for presentation, or an empty string when none is known. */
    public String reverseText() {
        return reverseName == null ? "" : reverseName;
    }

    @Override
    public String toString() {
        return displayHost();
    }
}
