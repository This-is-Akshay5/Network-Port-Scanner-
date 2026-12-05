package com.nps.scanner.tcp;

import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanTechnique;
import com.nps.models.Target;
import com.nps.scanner.ProbeOutcome;
import com.nps.scanner.ScanControl;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.PortUnreachableException;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.Locale;

/**
 * TCP connect scan using a genuine three-way handshake through
 * {@link java.net.Socket}. Requires no elevated privileges.
 */
public final class TcpConnectScanner {

    private final int timeoutMs;

    public TcpConnectScanner(int timeoutMs) {
        if (timeoutMs < 1) {
            throw new IllegalArgumentException("timeout must be positive");
        }
        this.timeoutMs = timeoutMs;
    }

    public int timeoutMs() {
        return timeoutMs;
    }

    public ProbeOutcome scan(Target target, int port) {
        return scan(target, port, timeoutMs, null);
    }

    /**
     * Scans with an explicit timeout and an optional control registry, so a
     * deadline or cancellation closes the socket while {@code connect()} is
     * blocking instead of waiting for the operating-system timeout.
     */
    public ProbeOutcome scan(Target target, int port, int timeout, ScanControl control) {
        long startNanos = System.nanoTime();
        if (timeout < 1) {
            return ProbeOutcome.of(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                    PortState.ERROR, "no time remained before this probe", Confidence.LOW, 0);
        }
        Socket raw = new Socket();
        ScanControl.Registration registration = null;
        if (control != null) {
            registration = control.register(raw);
            if (registration.isClosed()) {
                return ProbeOutcome.error(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                        control.isCancelled() ? "scan cancelled before the TCP probe"
                                : "scan deadline reached before the TCP probe",
                        elapsedMs(startNanos));
            }
        }
        try (Socket socket = raw) {
            socket.setTcpNoDelay(true);
            socket.connect(new InetSocketAddress(target.address(), port), timeout);
            long elapsed = elapsedMs(startNanos);
            return ProbeOutcome.of(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                    PortState.OPEN, "TCP handshake completed in " + elapsed + " ms",
                    Confidence.HIGH, elapsed);
        } catch (IOException e) {
            // A socket closed by cancellation or expiry is not an ordinary
            // remote network failure; report the terminal cause instead.
            if (control != null && (control.isCancelled() || control.isExpired())) {
                return ProbeOutcome.error(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                        control.isCancelled() ? "scan cancelled; the active socket was closed"
                                : "scan deadline reached; the active socket was closed",
                        elapsedMs(startNanos));
            }
            return classifyFailure(target, port, e, elapsedMs(startNanos), timeout);
        } catch (SecurityException e) {
            return ProbeOutcome.error(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                    "connection blocked by local security policy", elapsedMs(startNanos));
        } finally {
            if (registration != null) {
                registration.close();
            }
        }
    }

    /**
     * Maps connect failures to port states. Kept static and package-visible so the
     * classification can be tested deterministically with synthetic exceptions.
     */
    static ProbeOutcome classifyFailure(Target target, int port, IOException e, long elapsedMs,
                                        int timeoutMs) {
        if (e instanceof SocketTimeoutException) {
            return ProbeOutcome.of(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                    PortState.FILTERED,
                    "no TCP response within " + timeoutMs + " ms (timeout; host may be filtered or silent)",
                    Confidence.MEDIUM, elapsedMs);
        }
        if (e instanceof NoRouteToHostException) {
            return ProbeOutcome.error(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                    "no route to host", elapsedMs);
        }
        if (e instanceof PortUnreachableException) {
            return ProbeOutcome.of(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                    PortState.CLOSED, "ICMP port unreachable received", Confidence.HIGH, elapsedMs);
        }
        if (e instanceof ConnectException) {
            String message = safeMessage(e);
            if (isRefused(message)) {
                return ProbeOutcome.of(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                        PortState.CLOSED, "connection refused by host", Confidence.HIGH, elapsedMs);
            }
            if (message.toLowerCase(Locale.ROOT).contains("timed out")) {
                return ProbeOutcome.of(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                        PortState.FILTERED, "connection attempt timed out", Confidence.MEDIUM,
                        elapsedMs);
            }
            return ProbeOutcome.error(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                    "connect failed: " + message, elapsedMs);
        }
        if (e instanceof SocketException) {
            String message = safeMessage(e).toLowerCase(Locale.ROOT);
            if (message.contains("refused") || message.contains("reset")) {
                return ProbeOutcome.of(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                        PortState.CLOSED, "connection reset or refused", Confidence.HIGH, elapsedMs);
            }
            if (message.contains("unreachable")) {
                return ProbeOutcome.error(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                        "network unreachable: " + safeMessage(e), elapsedMs);
            }
            return ProbeOutcome.error(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                    "socket error: " + safeMessage(e), elapsedMs);
        }
        return ProbeOutcome.error(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                "I/O error: " + safeMessage(e), elapsedMs);
    }

    private static boolean isRefused(String message) {
        String lower = message.toLowerCase(Locale.ROOT);
        return lower.contains("refused") || lower.contains("reset");
    }

    private static String safeMessage(Exception e) {
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : message.trim();
    }

    private static long elapsedMs(long startNanos) {
        return Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
    }
}
