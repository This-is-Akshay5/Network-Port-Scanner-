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
 */
public final class NeighborCache {

    private static final Pattern MAC = Pattern.compile("([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})");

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
        if (output == null || output.isBlank()) {
            return null;
        }
        for (String line : output.split("\\R")) {
            if (!line.contains(ip)) {
                continue;
            }
            String lower = line.toLowerCase(Locale.ROOT);
            if (lower.contains("incomplete") || lower.contains("no entry")) {
                continue;
            }
            Matcher matcher = MAC.matcher(line);
            if (matcher.find()) {
                return parseMac(matcher.group(1));
            }
        }
        return null;
    }

    static byte[] parseMac(String text) {
        String[] parts = text.split(":");
        byte[] mac = new byte[6];
        for (int i = 0; i < 6; i++) {
            mac[i] = (byte) Integer.parseInt(parts[i], 16);
        }
        return mac;
    }
}
