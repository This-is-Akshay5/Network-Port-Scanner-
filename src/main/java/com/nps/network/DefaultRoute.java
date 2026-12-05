package com.nps.network;

import com.nps.config.PlatformInfo;

import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Discovers the IPv4 default gateway. Reads the operating system routing table
 * only; no network traffic is generated and no user input reaches a process.
 */
public final class DefaultRoute {

    private static final Pattern IPV4 = Pattern.compile("\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b");
    private static final int MAX_OUTPUT_BYTES = 64 * 1024;

    private DefaultRoute() {
    }

    public static Optional<InetAddress> ipv4Gateway(PlatformInfo platform) {
        try {
            if (platform.isMac()) {
                Optional<InetAddress> gateway = parseMacRoute(run(List.of("route", "-n", "get", "default")));
                if (gateway.isPresent()) {
                    return gateway;
                }
                return parseMacNetstat(run(List.of("netstat", "-rn", "-f", "inet")));
            }
            if (platform.isWindows()) {
                return parseWindowsRoute(run(List.of("route", "print", "-4")));
            }
            if (platform.isLinux()) {
                return linuxRoute();
            }
        } catch (RuntimeException e) {
            return Optional.empty();
        }
        return Optional.empty();
    }

    static Optional<InetAddress> parseMacRoute(String output) {
        if (output == null) {
            return Optional.empty();
        }
        for (String line : output.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("gateway:")) {
                Matcher matcher = IPV4.matcher(trimmed.substring("gateway:".length()));
                if (matcher.find()) {
                    return toAddress(matcher.group(1));
                }
            }
        }
        return Optional.empty();
    }

    static Optional<InetAddress> parseMacNetstat(String output) {
        if (output == null) {
            return Optional.empty();
        }
        for (String line : output.split("\n")) {
            String trimmed = line.trim();
            String[] parts = trimmed.split("\\s+");
            if (parts.length >= 2 && parts[0].equals("default")) {
                Matcher matcher = IPV4.matcher(parts[1]);
                if (matcher.find()) {
                    return toAddress(matcher.group(1));
                }
            }
            if (parts.length >= 3 && parts[0].equals("0.0.0.0") && parts[1].equals("0.0.0.0")) {
                return toAddress(parts[2]);
            }
        }
        return Optional.empty();
    }

    static Optional<InetAddress> parseWindowsRoute(String output) {
        if (output == null) {
            return Optional.empty();
        }
        boolean inIpv4Table = false;
        for (String line : output.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("IPv4 Route Table")) {
                inIpv4Table = true;
            }
            if (!inIpv4Table) {
                continue;
            }
            String[] parts = trimmed.split("\\s+");
            if (parts.length >= 4 && parts[0].equals("0.0.0.0") && parts[1].equals("0.0.0.0")) {
                Matcher matcher = IPV4.matcher(parts[2]);
                if (matcher.matches()) {
                    return toAddress(parts[2]);
                }
            }
        }
        return Optional.empty();
    }

    private static Optional<InetAddress> linuxRoute() {
        try {
            Path route = Path.of("/proc/net/route");
            if (!Files.isReadable(route)) {
                return Optional.empty();
            }
            for (String line : Files.readAllLines(route, StandardCharsets.US_ASCII)) {
                String[] parts = line.trim().split("\\s+");
                if (parts.length >= 3 && parts[1].equals("00000000")) {
                    long value = Long.parseLong(parts[2], 16);
                    byte[] raw = new byte[]{
                            (byte) (value & 0xff),
                            (byte) ((value >>> 8) & 0xff),
                            (byte) ((value >>> 16) & 0xff),
                            (byte) ((value >>> 24) & 0xff)
                    };
                    return Optional.of(InetAddress.getByAddress(raw));
                }
            }
        } catch (IOException | NumberFormatException e) {
            return Optional.empty();
        }
        return Optional.empty();
    }

    static String run(List<String> command) {
        Process process = null;
        try {
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            process = builder.start();
            String output;
            try (InputStream in = process.getInputStream()) {
                byte[] bytes = in.readNBytes(MAX_OUTPUT_BYTES);
                output = new String(bytes, StandardCharsets.UTF_8);
            }
            if (!process.waitFor(3, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return "";
            }
            return output;
        } catch (IOException e) {
            return "";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            if (process != null) {
                process.destroyForcibly();
            }
            return "";
        }
    }

    private static Optional<InetAddress> toAddress(String text) {
        try {
            return Optional.ofNullable(InetAddress.getByName(text));
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    static Optional<Inet4Address> asIpv4(InetAddress address) {
        return address instanceof Inet4Address v4 ? Optional.of(v4) : Optional.empty();
    }
}
