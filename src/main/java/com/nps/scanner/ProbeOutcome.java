package com.nps.scanner;

import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanTechnique;
import com.nps.models.Target;

/**
 * Raw probe outcome produced by a scan engine. Deliberately separate from
 * {@link com.nps.models.ScanResult} so engines cannot accidentally attach service
 * data they did not observe.
 */
public record ProbeOutcome(Target target, int port, Protocol protocol, ScanTechnique technique,
                           PortState state, String evidence, Confidence confidence,
                           long durationMs, String error) {

    public ProbeOutcome {
        evidence = evidence == null ? "" : evidence;
        confidence = confidence == null ? Confidence.NONE : confidence;
    }

    public static ProbeOutcome of(Target target, int port, Protocol protocol, ScanTechnique technique,
                                  PortState state, String evidence, Confidence confidence,
                                  long durationMs) {
        return new ProbeOutcome(target, port, protocol, technique, state, evidence, confidence,
                durationMs, null);
    }

    public static ProbeOutcome error(Target target, int port, Protocol protocol,
                                     ScanTechnique technique, String message, long durationMs) {
        return new ProbeOutcome(target, port, protocol, technique, PortState.ERROR,
                "probe error: " + message, Confidence.LOW, durationMs, message);
    }
}
