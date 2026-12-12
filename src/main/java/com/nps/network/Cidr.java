package com.nps.network;

import com.nps.models.AddressFamily;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * CIDR block with explicit, bounded expansion. Parsing is done with integer math
 * rather than InetAddress CIDR tricks so that masks are validated before any
 * address is produced.
 */
public final class Cidr {

    private static final BigInteger TWO = BigInteger.valueOf(2);

    private final byte[] base;
    private final int prefixLength;
    private final AddressFamily family;
    private final String text;

    private Cidr(byte[] base, int prefixLength, AddressFamily family, String text) {
        this.base = base;
        this.prefixLength = prefixLength;
        this.family = family;
        this.text = text;
    }

    public static Cidr parse(String spec) {
        Objects.requireNonNull(spec, "spec");
        String trimmed = spec.trim();
        int slash = trimmed.indexOf('/');
        if (slash <= 0 || slash == trimmed.length() - 1 || trimmed.indexOf('/', slash + 1) >= 0) {
            throw new IllegalArgumentException("invalid CIDR notation: " + spec);
        }
        String addressPart = trimmed.substring(0, slash);
        String prefixPart = trimmed.substring(slash + 1);
        final int prefix;
        try {
            prefix = Integer.parseInt(prefixPart);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("invalid CIDR prefix length: " + prefixPart);
        }

        if (addressPart.indexOf(':') >= 0) {
            if (prefix < 0 || prefix > 128) {
                throw new IllegalArgumentException("IPv6 prefix length must be between 0 and 128: " + spec);
            }
            byte[] raw = parseIpv6Literal(addressPart);
            return new Cidr(mask(raw, prefix), prefix, AddressFamily.IPV6, trimmed);
        }

        if (prefix < 0 || prefix > 32) {
            throw new IllegalArgumentException("IPv4 prefix length must be between 0 and 32: " + spec);
        }
        byte[] raw = parseIpv4Literal(addressPart);
        return new Cidr(mask(raw, prefix), prefix, AddressFamily.IPV4, trimmed);
    }

    public AddressFamily family() {
        return family;
    }

    public int prefixLength() {
        return prefixLength;
    }

    public String text() {
        return text;
    }

    public InetAddress network() {
        return toAddress(base);
    }

    public InetAddress broadcast() {
        byte[] last = base.clone();
        int bits = family == AddressFamily.IPV4 ? 32 : 128;
        for (int bit = prefixLength; bit < bits; bit++) {
            int byteIndex = bit / 8;
            last[byteIndex] |= (byte) (1 << (7 - (bit % 8)));
        }
        return toAddress(last);
    }

    /** Number of addresses described by the block, before host exclusion. */
    public BigInteger addressCount() {
        int bits = family == AddressFamily.IPV4 ? 32 : 128;
        return TWO.pow(bits - prefixLength);
    }

    /**
     * Number of addresses that will be produced by {@link #expand(int)}: for IPv4
     * blocks of /30 or larger the network and broadcast addresses are excluded.
     */
    public BigInteger hostCount() {
        BigInteger count = addressCount();
        if (family == AddressFamily.IPV4 && prefixLength <= 30) {
            return count.subtract(TWO);
        }
        return count;
    }

    public boolean contains(InetAddress address) {
        byte[] candidate = address.getAddress();
        if (candidate.length != base.length) {
            return false;
        }
        for (int bit = 0; bit < prefixLength; bit++) {
            int mask = 1 << (7 - (bit % 8));
            int index = bit / 8;
            if ((candidate[index] & mask) != (base[index] & mask)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Expand the block into individual addresses, refusing to exceed {@code limit}.
     *
     * @throws IllegalArgumentException when the block would produce more addresses
     *         than the caller allows
     */
    public List<InetAddress> expand(int limit) {
        if (limit < 1) {
            throw new IllegalArgumentException("expansion limit must be positive");
        }
        BigInteger hosts = hostCount();
        if (hosts.compareTo(BigInteger.valueOf(limit)) > 0) {
            throw new IllegalArgumentException("CIDR block " + text + " contains " + hosts
                    + " hosts which exceeds the target limit of " + limit
                    + "; narrow the range or raise --max-targets");
        }
        int total = hosts.intValueExact();
        List<InetAddress> addresses = new ArrayList<>(total);
        BigInteger start = new BigInteger(1, base);
        if (family == AddressFamily.IPV4 && prefixLength <= 30) {
            start = start.add(BigInteger.ONE); // skip network and broadcast addresses
        }
        for (int i = 0; i < total; i++) {
            addresses.add(toAddress(fromBigInteger(start.add(BigInteger.valueOf(i)), base.length)));
        }
        return addresses;
    }

    private static byte[] fromBigInteger(BigInteger value, int length) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[length];
        int copy = Math.min(raw.length, length);
        System.arraycopy(raw, raw.length - copy, out, length - copy, copy);
        return out;
    }

    private static byte[] mask(byte[] raw, int prefix) {
        byte[] out = raw.clone();
        for (int bit = prefix; bit < raw.length * 8; bit++) {
            out[bit / 8] &= (byte) ~(1 << (7 - (bit % 8)));
        }
        return out;
    }

    private static InetAddress toAddress(byte[] raw) {
        try {
            return InetAddress.getByAddress(raw);
        } catch (UnknownHostException e) {
            throw new IllegalStateException("invalid address length", e);
        }
    }

    static byte[] parseIpv4Literal(String text) {
        String[] parts = text.split("\\.", -1);
        if (parts.length != 4) {
            throw new IllegalArgumentException("invalid IPv4 address: " + text);
        }
        byte[] raw = new byte[4];
        for (int i = 0; i < 4; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 3) {
                throw new IllegalArgumentException("invalid IPv4 address: " + text);
            }
            for (int c = 0; c < part.length(); c++) {
                char digit = part.charAt(c);
                if (digit < '0' || digit > '9') {
                    throw new IllegalArgumentException("invalid IPv4 address: " + text);
                }
            }
            if (part.length() > 1 && part.charAt(0) == '0') {
                throw new IllegalArgumentException(
                        "ambiguous IPv4 octet with leading zero (octal is not accepted): " + text);
            }
            int value = Integer.parseInt(part);
            if (value > 255) {
                throw new IllegalArgumentException("IPv4 octet out of range: " + text);
            }
            raw[i] = (byte) value;
        }
        return raw;
    }

    static byte[] parseIpv6Literal(String text) {
        String host = text;
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (host.indexOf('%') >= 0) {
            throw new IllegalArgumentException(
                    "an IPv6 zone identifier is not valid in a CIDR block or literal: " + text);
        }
        for (int index = 0; index < host.length(); index++) {
            char c = host.charAt(index);
            boolean allowed = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
            if (!allowed) {
                // Never let a host name reach a name lookup through a CIDR block.
                throw new IllegalArgumentException("invalid IPv6 address: " + text);
            }
        }
        try {
            InetAddress address = InetAddress.getByName(host);
            byte[] raw = address.getAddress();
            if (raw.length != 16) {
                throw new IllegalArgumentException("not an IPv6 address: " + text);
            }
            return raw;
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("invalid IPv6 address: " + text);
        }
    }

    @Override
    public String toString() {
        return text;
    }
}
