package com.nps.network;

import com.nps.config.PlatformInfo;

import java.io.ByteArrayOutputStream;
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
                Optional<InetAddress> gateway = validGateway(parts[1]);
                if (gateway.isPresent()) {
                    return gateway;
                }
            }
            if (parts.length >= 3 && parts[0].equals("0.0.0.0") && parts[1].equals("0.0.0.0")) {
                Optional<InetAddress> gateway = validGateway(parts[2]);
                if (gateway.isPresent()) {
                    return gateway;
                }
            }
        }
        return Optional.empty();
    }

    /**
     * Parses {@code route print -4}. The table headings are localized on Windows,
     * so the parser does not depend on the English "IPv4 Route Table" text: it
     * selects default rows by their numeric columns and returns the route with the
     * lowest metric. Columns are Destination, Netmask, Gateway, Interface, Metric.
     */
    static Optional<InetAddress> parseWindowsRoute(String output) {
        if (output == null) {
            return Optional.empty();
        }
        Optional<InetAddress> best = Optional.empty();
        long bestMetric = Long.MAX_VALUE;
        for (String line : output.split("\\R")) {
            String[] parts = line.trim().split("\\s+");
            if (parts.length < 5 || !parts[0].equals("0.0.0.0")
                    || !parts[1].equals("0.0.0.0")) {
                continue;
            }
            Optional<InetAddress> gateway = validGateway(parts[2]);
            if (gateway.isEmpty()) {
                continue;
            }
            long metric;
            try {
                metric = Long.parseLong(parts[4]);
            } catch (NumberFormatException e) {
                metric = Long.MAX_VALUE;
            }
            if (best.isEmpty() || metric < bestMetric) {
                best = gateway;
                bestMetric = metric;
            }
        }
        return best;
    }

    /**
     * Parses {@code /proc/net/route}. Several default routes can exist; the one
     * with the lowest metric (column 7) wins, and a zero gateway is skipped.
     */
    private static Optional<InetAddress> linuxRoute() {
        try {
            Path route = Path.of("/proc/net/route");
            if (!Files.isReadable(route)) {
                return Optional.empty();
            }
            Optional<InetAddress> best = Optional.empty();
            long bestMetric = Long.MAX_VALUE;
            for (String line : Files.readAllLines(route, StandardCharsets.US_ASCII)) {
                String[] parts = line.trim().split("\\s+");
                if (parts.length < 3 || !parts[1].equals("00000000")) {
                    continue;
                }
                if (parts[2].equals("00000000")) {
                    continue;
                }
                long value = Long.parseLong(parts[2], 16);
                byte[] raw = new byte[]{
                        (byte) (value & 0xff),
                        (byte) ((value >>> 8) & 0xff),
                        (byte) ((value >>> 16) & 0xff),
                        (byte) ((value >>> 24) & 0xff)
                };
                long metric = 0L;
                if (parts.length >= 7) {
                    try {
                        metric = Long.parseLong(parts[6]);
                    } catch (NumberFormatException e) {
                        metric = Long.MAX_VALUE;
                    }
                }
                if (best.isEmpty() || metric < bestMetric) {
                    best = Optional.of(InetAddress.getByAddress(raw));
                    bestMetric = metric;
                }
            }
            return best;
        } catch (IOException | NumberFormatException e) {
            return Optional.empty();
        }
    }

    /**
     * Runs a fixed system command with a bounded wait.
     *
     * <p>The child's output is drained on a separate thread while the caller
     * waits, so a command that writes more than the operating system pipe buffer
     * cannot block on its own write and deadlock the caller. The captured text is
     * bounded to {@value #MAX_OUTPUT_BYTES} bytes; everything past the limit is
     * still read and discarded so the child always reaches end-of-file. The wait
     * is bounded to three seconds, and the process is always destroyed and reaped
     * on timeout or interruption.
     */
    static String run(List<String> command) {
        Process process = null;
        Thread drain = null;
        ByteArrayOutputStream captured = new ByteArrayOutputStream(4096);
        try {
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            Process started = builder.start();
            process = started;
            drain = Thread.ofVirtual().name("nps-route-output").start(
                    () -> capture(started, captured));
            if (!process.waitFor(3, TimeUnit.SECONDS)) {
                return "";
            }
            // The child has exited, so the pipe reaches end-of-file promptly.
            drain.join(1_000L);
            return text(captured);
        } catch (IOException e) {
            return "";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "";
        } finally {
            if (drain != null) {
                drain.interrupt();
            }
            if (process != null) {
                if (process.isAlive()) {
                    process.destroyForcibly();
                }
                try {
                    process.waitFor(1, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    /**
     * Reads the merged output stream to end-of-file, keeping at most
     * {@value #MAX_OUTPUT_BYTES} bytes. Reading to end-of-file matters: a child
     * that is blocked on a full pipe never exits, so a caller that waits first
     * would always hit the timeout.
     */
    private static void capture(Process process, ByteArrayOutputStream captured) {
        byte[] chunk = new byte[8192];
        try (InputStream in = process.getInputStream()) {
            int read;
            while ((read = in.read(chunk)) != -1) {
                synchronized (captured) {
                    int room = MAX_OUTPUT_BYTES - captured.size();
                    if (room > 0) {
                        captured.write(chunk, 0, Math.min(room, read));
                    }
                }
            }
        } catch (IOException e) {
            // The process was destroyed or the pipe closed; keep what we have.
        }
    }

    /** Snapshot of the captured text; the reader thread may still be running. */
    private static String text(ByteArrayOutputStream captured) {
        synchronized (captured) {
            return captured.toString(StandardCharsets.UTF_8);
        }
    }

    /** Parses and validates a gateway address; 0.0.0.0 is not a gateway. */
    private static Optional<InetAddress> validGateway(String text) {
        if (text == null) {
            return Optional.empty();
        }
        Matcher matcher = IPV4.matcher(text);
        if (!matcher.matches() || text.equals("0.0.0.0")) {
            return Optional.empty();
        }
        Optional<InetAddress> address = toAddress(text);
        return address.filter(value -> asIpv4(value).isPresent());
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
