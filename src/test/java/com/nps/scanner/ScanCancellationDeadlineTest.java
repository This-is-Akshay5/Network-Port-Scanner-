package com.nps.scanner;

import com.nps.detection.ServiceDetector;
import com.nps.detection.TlsInspector;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.Target;
import com.nps.scanner.udp.UdpScanner;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Terminal controls must refuse UDP, service detection and TLS work. */
class ScanCancellationDeadlineTest {

    private static Target loopback() throws Exception {
        return Target.of(InetAddress.getByName("127.0.0.1"));
    }

    @Test
    void udpDeadlineIsReportedAsCancelledNotAsUncertainSilence() throws Exception {
        ScanControl control = new ScanControl();
        control.expire();
        ProbeOutcome outcome = new UdpScanner(500, 2).scan(loopback(), 53, control, null);
        assertEquals(PortState.ERROR, outcome.state());
        assertTrue(outcome.evidence().contains("deadline"), outcome.evidence());
    }

    @Test
    void cancelledUdpScanAlsoStopsRetries() throws Exception {
        ScanControl control = new ScanControl();
        control.cancel();
        ProbeOutcome outcome = new UdpScanner(500, 2).scan(loopback(), 53, control, null);
        assertEquals(PortState.ERROR, outcome.state());
        assertTrue(outcome.evidence().contains("cancelled"), outcome.evidence());
    }

    @Test
    void serviceDetectionRefusesANewProbeAfterExpiry() throws Exception {
        ScanControl control = new ScanControl();
        control.expire();
        ServiceDetector detector = new ServiceDetector(100, 100);
        ServiceDetector.Detection detection = detector.detect(loopback(), 22, Protocol.TCP,
                PortState.OPEN, control, null);
        assertFalse(detection.service().known());
        assertTrue(detection.evidence().contains("terminal"));
    }

    @Test
    void tlsInspectionRefusesANewHandshakeAfterCancellation() throws Exception {
        ScanControl control = new ScanControl();
        control.cancel();
        assertThrows(java.io.IOException.class, () -> TlsInspector.inspect(
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 1),
                "localhost", false, 100, 100, null, control, null));
    }

    @Test
    void runtimeBudgetRefusesServiceDetectionAfterExhaustion() throws Exception {
        ScanControl control = new ScanControl();
        ProbeBudget.RuntimeBudget runtime = new ProbeBudget.RuntimeBudget(0);
        ServiceDetector detector = new ServiceDetector(100, 100);
        ServiceDetector.Detection detection = detector.detect(loopback(), 22, Protocol.TCP,
                PortState.OPEN, control, runtime);
        assertFalse(detection.service().known());
        assertTrue(runtime.denied() > 0,
                "the exhausted budget must refuse the probe: " + detection.evidence());
    }
}
