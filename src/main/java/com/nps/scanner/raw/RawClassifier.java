package com.nps.scanner.raw;

import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.ScanTechnique;

/**
 * Technique-specific interpretation of raw TCP/ICMP evidence.
 *
 * <p>Rules are deliberately conservative:
 * <ul>
 *   <li>SYN: SYN/ACK proves a listener; RST proves closed; silence means filtered.</li>
 *   <li>ACK: RST proves the port is unfiltered. An ACK scan can never prove that a
 *       service is listening, so OPEN is never produced.</li>
 *   <li>FIN/NULL/XMAS: RST proves closed. Silence is open|filtered by design and is
 *       never presented as a definitive open service.</li>
 * </ul>
 */
public final class RawClassifier {

    private RawClassifier() {
    }

    public static PortState forTcpResponse(ScanTechnique technique, boolean syn, boolean ack, boolean rst) {
        return switch (technique) {
            case TCP_SYN -> {
                if (syn && ack) {
                    yield PortState.OPEN;
                }
                if (rst) {
                    yield PortState.CLOSED;
                }
                yield null;
            }
            case TCP_ACK -> rst ? PortState.UNFILTERED : null;
            case TCP_FIN, TCP_NULL, TCP_XMAS -> rst ? PortState.CLOSED : null;
            default -> null;
        };
    }

    /** State assigned when no response arrives before the probe deadline. */
    public static PortState forTimeout(ScanTechnique technique) {
        return switch (technique) {
            case TCP_SYN -> PortState.FILTERED;
            case TCP_ACK -> PortState.FILTERED;
            case TCP_FIN, TCP_NULL, TCP_XMAS -> PortState.OPEN_OR_FILTERED;
            default -> PortState.FILTERED_OR_UNKNOWN;
        };
    }

    /**
     * State assigned when an ICMP error refers to the probe.
     *
     * @param type ICMP type (3 = destination unreachable, 11 = time exceeded)
     * @param code ICMP code
     */
    public static PortState forIcmpError(ScanTechnique technique, int type, int code) {
        if (type == 3) {
            if (code == 3) {
                // Port unreachable: for UDP this means closed. For TCP techniques it
                // indicates an intermediary rejecting the probe, i.e. filtered.
                return technique == ScanTechnique.UDP ? PortState.CLOSED : PortState.FILTERED;
            }
            return PortState.FILTERED;
        }
        if (type == 11 || type == 12) {
            return PortState.FILTERED;
        }
        return PortState.FILTERED_OR_UNKNOWN;
    }

    public static Confidence confidenceFor(ScanTechnique technique, PortState state) {
        if (state == PortState.OPEN && technique == ScanTechnique.TCP_SYN) {
            return Confidence.HIGH;
        }
        if (state == PortState.CLOSED) {
            return Confidence.HIGH;
        }
        if (state == PortState.UNFILTERED) {
            return Confidence.HIGH;
        }
        if (state == PortState.OPEN_OR_FILTERED) {
            return Confidence.LOW;
        }
        if (state == PortState.FILTERED) {
            return Confidence.MEDIUM;
        }
        return Confidence.LOW;
    }

    public static String evidenceFor(ScanTechnique technique, PortState state) {
        return switch (technique) {
            case TCP_SYN -> switch (state) {
                case OPEN -> "SYN/ACK received from target (half-open handshake)";
                case CLOSED -> "RST received from target";
                case FILTERED -> "no SYN/ACK or RST before timeout (filtered or dropped)";
                default -> "unexpected SYN response";
            };
            case TCP_ACK -> switch (state) {
                case UNFILTERED -> "RST received from target (port reachable; no listener state implied)";
                case FILTERED -> "no RST before timeout; port did not respond to ACK probe";
                default -> "unexpected ACK response";
            };
            case TCP_FIN, TCP_NULL, TCP_XMAS -> switch (state) {
                case CLOSED -> "RST received from target";
                case OPEN_OR_FILTERED ->
                        "no RST before timeout; open|filtered is inconclusive and does not prove a listener";
                case FILTERED -> "ICMP unreachable received";
                default -> "inconclusive raw TCP probe";
            };
            default -> state.label();
        };
    }

    /** Human-readable flag string, used in evidence output. */
    public static String flags(boolean syn, boolean ack, boolean rst, boolean fin, boolean psh, boolean urg) {
        StringBuilder sb = new StringBuilder();
        if (syn) {
            sb.append('S');
        }
        if (ack) {
            sb.append('A');
        }
        if (rst) {
            sb.append('R');
        }
        if (fin) {
            sb.append('F');
        }
        if (psh) {
            sb.append('P');
        }
        if (urg) {
            sb.append('U');
        }
        return sb.isEmpty() ? "-" : sb.toString();
    }
}
