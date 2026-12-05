package com.nps.scanner.udp;

import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanTechnique;
import com.nps.models.Target;
import com.nps.scanner.ProbeBudget;
import com.nps.scanner.ProbeOutcome;
import com.nps.scanner.ScanControl;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.Locale;

/**
 * UDP probe engine.
 *
 * <p>Classification follows these rules and never treats silence as proof:
 * <ul>
 *   <li>a datagram received from the target port: OPEN (the responder answered)</li>
 *   <li>ICMP port unreachable: CLOSED</li>
 *   <li>other ICMP unreachable / network error: FILTERED</li>
 *   <li>timeout: OPEN_OR_FILTERED, explicitly uncertain</li>
 * </ul>
 *
 * <p>The socket participates in {@link ScanControl}: it is registered atomically,
 * the receive timeout is narrowed to the scan deadline, retries stop when the
 * scan is cancelled or expires, and the registration is closed on every exit.
 * Silence observed because the control became terminal is not classified as an
 * ordinary remote filtered/closed response.
 */
public final class UdpScanner {

    private static final int MAX_RESPONSE_BYTES = 8192;

    private final int timeoutMs;
    private final int retries;

    public UdpScanner(int timeoutMs, int retries) {
        if (timeoutMs < 1) {
            throw new IllegalArgumentException("timeout must be positive");
        }
        if (retries < 0) {
            throw new IllegalArgumentException("retries must be >= 0");
        }
        this.timeoutMs = timeoutMs;
        this.retries = retries;
    }

    public ProbeOutcome scan(Target target, int port) {
        return scan(target, port, null, null);
    }

    public ProbeOutcome scan(Target target, int port, ScanControl control) {
        return scan(target, port, control, null);
    }

    public ProbeOutcome scan(Target target, int port, ScanControl control,
                             ProbeBudget.RuntimeBudget runtime) {
        long startNanos = System.nanoTime();
        String lastError = null;
        for (int attempt = 0; attempt <= retries; attempt++) {
            if (terminal(control)) {
                return cancelled(target, port, control, startNanos);
            }
            if (runtime != null && !runtime.tryAcquire("udp-transport")) {
                return ProbeOutcome.error(target, port, Protocol.UDP, ScanTechnique.UDP,
                        "network-operation budget exhausted before the UDP probe", elapsedMs(startNanos));
            }
            if (Thread.currentThread().isInterrupted()) {
                return ProbeOutcome.error(target, port, Protocol.UDP, ScanTechnique.UDP,
                        "interrupted before the UDP probe", elapsedMs(startNanos));
            }
            DatagramSocket socket = null;
            ScanControl.Registration registration = null;
            try {
                socket = new DatagramSocket();
                int effectiveTimeout = control == null ? timeoutMs
                        : control.effectiveTimeoutMillis(timeoutMs);
                socket.setSoTimeout(effectiveTimeout);
                if (control != null) {
                    registration = control.register(socket);
                    if (registration.isClosed()) {
                        return cancelled(target, port, control, startNanos);
                    }
                }
                socket.connect(new InetSocketAddress(target.address(), port));
                byte[] payload = UdpPayloads.payloadFor(port);
                socket.send(new DatagramPacket(payload, payload.length, target.address(), port));
                long attemptStart = System.nanoTime();
                while (true) {
                    DatagramPacket response = new DatagramPacket(new byte[MAX_RESPONSE_BYTES],
                            MAX_RESPONSE_BYTES);
                    try {
                        socket.receive(response);
                    } catch (SocketTimeoutException e) {
                        break; // retry or classify as uncertain below
                    }
                    // Datagrams from unexpected senders are discarded by connect().
                    if (!response.getAddress().equals(target.address())
                            || response.getPort() != port) {
                        continue;
                    }
                    long elapsed = elapsedMs(startNanos);
                    String evidence = "UDP response received (" + response.getLength()
                            + " bytes) in " + elapsedMs(attemptStart) + " ms after "
                            + UdpPayloads.describeProbe(port);
                    return ProbeOutcome.of(target, port, Protocol.UDP, ScanTechnique.UDP,
                            PortState.OPEN, evidence, Confidence.MEDIUM, elapsed);
                }
            } catch (PortUnreachableException e) {
                return ProbeOutcome.of(target, port, Protocol.UDP, ScanTechnique.UDP,
                        PortState.CLOSED, "ICMP port unreachable received", Confidence.HIGH,
                        elapsedMs(startNanos));
            } catch (SocketException e) {
                if (terminal(control)) {
                    return cancelled(target, port, control, startNanos);
                }
                String message = safeMessage(e).toLowerCase(Locale.ROOT);
                long elapsed = elapsedMs(startNanos);
                if (message.contains("refused")) {
                    return ProbeOutcome.of(target, port, Protocol.UDP, ScanTechnique.UDP,
                            PortState.CLOSED, "ICMP port unreachable (connection refused)",
                            Confidence.HIGH, elapsed);
                }
                if (message.contains("unreachable") || message.contains("no route")) {
                    return ProbeOutcome.of(target, port, Protocol.UDP, ScanTechnique.UDP,
                            PortState.FILTERED, "ICMP unreachable: " + safeMessage(e),
                            Confidence.MEDIUM, elapsed);
                }
                lastError = safeMessage(e);
            } catch (IOException e) {
                lastError = safeMessage(e);
            } finally {
                if (registration != null) {
                    registration.close();
                } else if (socket != null) {
                    socket.close();
                }
            }
            if (terminal(control)) {
                return cancelled(target, port, control, startNanos);
            }
        }
        long elapsed = elapsedMs(startNanos);
        if (lastError != null) {
            return ProbeOutcome.error(target, port, Protocol.UDP, ScanTechnique.UDP,
                    lastError, elapsed);
        }
        return ProbeOutcome.of(target, port, Protocol.UDP, ScanTechnique.UDP,
                PortState.OPEN_OR_FILTERED,
                "no UDP response after " + (retries + 1) + " attempt(s) within " + timeoutMs
                        + " ms; silence cannot distinguish open from filtered",
                Confidence.LOW, elapsed);
    }

    private ProbeOutcome cancelled(Target target, int port, ScanControl control,
                                     long startNanos) {
        String reason = control != null && control.isCancelled()
                ? "scan cancelled; UDP probe did not complete"
                : "scan deadline reached; UDP probe did not complete";
        return ProbeOutcome.error(target, port, Protocol.UDP, ScanTechnique.UDP, reason,
                elapsedMs(startNanos));
    }

    private static boolean terminal(ScanControl control) {
        return control != null && (control.isCancelled() || control.isExpired());
    }

    private static String safeMessage(Exception e) {
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : message.trim();
    }

    private static long elapsedMs(long startNanos) {
        return Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
    }
}
