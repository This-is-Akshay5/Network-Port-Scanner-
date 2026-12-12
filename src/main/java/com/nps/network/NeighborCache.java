package com.nps.network;

import com.nps.config.PlatformInfo;

import java.net.InetAddress;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Read-only lookup of the operating system neighbour cache. Used only as a
 * fallback when active ARP resolution via the packet backend fails.
 *
 * <p>Both supported MAC notations are parsed: colon separated (Linux, macOS) and
 * hyphen separated (Windows). macOS may print octets without leading zeros, so
 * each octet is validated as one or two hexadecimal digits and the result must
 * have exactly six octets. An address only matches a complete token, so a query
 * for 10.0.0.1 never matches a line for 10.0.0.10.
 */
public final class NeighborCache {

    private static final Pattern MAC = Pattern.compile(
            "\\b([0-9a-fA-F]{1,2}(?:[:\\-][0-9a-fA-F]{1,2}){5})\\b");
    private static final Pattern INCOMPLETE = Pattern.compile(
            "(?i)incomplete|no entry|invalid|not found|no arp entr");

    private NeighborCache() {
    }

    public static byte[] lookupMac(InetAddress address, PlatformInfo platform) {
        String ip = address.getHostAddress();
        String output;
        if (platform.isWindows()) {
            output = DefaultRoute.run(List.of("arp", "-a", ip));
        } else {
            output = DefaultRoute.run(List.of("arp", "-n", ip));
        }
        return parse(output, ip);
    }

    static byte[] parse(String output, String ip) {
        if (output == null || output.isBlank() || ip == null || ip.isBlank()) {
            return null;
        }
        for (String line : output.split("\\R")) {
            if (INCOMPLETE.matcher(line).find()) {
                continue;
            }
            if (!referencesAddress(line, ip)) {
                continue;
            }
            Matcher matcher = MAC.matcher(line);
            while (matcher.find()) {
                byte[] mac = parseMac(matcher.group(1));
                if (mac != null) {
                    return mac;
                }
            }
        }
        return null;
    }

    /**
     * True when the line contains the address as a complete token. A plain
     * {@code contains} would accept 10.0.0.10 for the query 10.0.0.1 and report
     * the wrong neighbour.
     */
    static boolean referencesAddress(String line, String ip) {
        int index = line.indexOf(ip);
        while (index >= 0) {
            int end = index + ip.length();
            boolean startOk = index == 0 || !isAddressCharacter(line.charAt(index - 1));
            boolean endOk = end >= line.length() || !isAddressCharacter(line.charAt(end));
            if (startOk && endOk) {
                return true;
            }
            index = line.indexOf(ip, index + 1);
        }
        return false;
    }

    private static boolean isAddressCharacter(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
                || c == '.' || c == ':';
    }

    /** Parses exactly six hexadecimal octets, or returns {@code null}. */
    static byte[] parseMac(String text) {
        if (text == null) {
            return null;
        }
        String[] parts = text.split("[:-]");
        if (parts.length != 6) {
            return null;
        }
        byte[] mac = new byte[6];
        for (int i = 0; i < 6; i++) {
            String part = parts[i].trim();
            if (part.isEmpty() || part.length() > 2) {
                return null;
            }
            try {
                mac[i] = (byte) Integer.parseInt(part, 16);
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return mac;
    }

    /** Human readable form used in evidence text. */
    public static String format(byte[] mac) {
        if (mac == null || mac.length != 6) {
            return "";
        }
        StringBuilder text = new StringBuilder(17);
        for (int i = 0; i < mac.length; i++) {
            if (i > 0) {
                text.append(':');
            }
            String hex = Integer.toHexString(mac[i] & 0xFF);
            if (hex.length() == 1) {
                text.append('0');
            }
            text.append(hex);
        }
        return text.toString().toLowerCase(Locale.ROOT);
    }
}
