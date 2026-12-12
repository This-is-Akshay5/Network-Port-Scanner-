package com.nps.detection;

import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ServiceInfo;
import com.nps.models.Target;
import com.nps.support.TestServers;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ServiceDetectorTest {

    private final ServiceDetector detector = new ServiceDetector(400, 500);

    private static Target loopback() throws IOException {
        return Target.of(InetAddress.getByName("127.0.0.1"));
    }

    @Test
    void detectsHttpVersionOnNonStandardPort() throws Exception {
        var server = TestServers.httpServer("nginx/1.25.3");
        try {
            ServiceDetector.Detection detection = detector.detect(loopback(),
                    server.getAddress().getPort(), Protocol.TCP, PortState.OPEN);
            assertTrue(detection.service().known(), detection.evidence());
            assertEquals("http", detection.service().name());
            assertEquals("nginx", detection.service().product());
            assertEquals("1.25.3", detection.service().version());
            assertTrue(detection.evidence().contains("HTTP"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void detectsSshBanner() throws Exception {
        try (ServerSocket server = TestServers.bannerServer(2222,
                "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")) {
            ServiceDetector.Detection detection = detector.detect(loopback(), 2222,
                    Protocol.TCP, PortState.OPEN);
            assertTrue(detection.service().known(), detection.evidence());
            assertEquals("ssh", detection.service().name());
            assertEquals("OpenSSH", detection.service().product());
            assertEquals("9.6p1", detection.service().version());
        } catch (BindException e) {
            Assumptions.abort("port 2222 is already in use");
        }
    }

    @Test
    void reportsUnknownBannerAsLowConfidenceUnknown() throws Exception {
        try (ServerSocket server = TestServers.bannerServer("HELLO WORLD\r\n")) {
            ServiceDetector.Detection detection = detector.detect(loopback(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            assertEquals("unknown", detection.service().name());
            assertEquals(Confidence.LOW, detection.service().confidence());
            assertFalse(detection.service().known());
        }
    }

    @Test
    void inspectsTlsCertificateOnHttpsPort() throws Exception {
        Path keystore = Path.of(getClass().getResource("/test-tls.p12").toURI());
        try (var server = TestServers.tlsServer(keystore, "changeit".toCharArray(), 8443)) {
            ServiceDetector.Detection detection = detector.detect(loopback(), 8443,
                    Protocol.TCP, PortState.OPEN);
            assertTrue(detection.service().known(), detection.evidence());
            assertEquals("https", detection.service().name());
            String version = detection.service().details().get("tlsVersion");
            assertNotNull(version, detection.evidence());
            assertTrue(version.startsWith("TLS"));
            assertEquals("true", detection.service().details().get("certSelfSigned"));
            assertEquals("false", detection.service().details().get("certExpired"));
            assertNotNull(detection.service().details().get("certNotAfter"));
        } catch (BindException e) {
            Assumptions.abort("port 8443 is already in use");
        }
    }

    @Test
    void detectsRedisPing() throws Exception {
        try (var server = TestServers.lineServer("PING", "+PONG\r\n", 6379)) {
            ServiceDetector.Detection detection = detector.detect(loopback(), 6379,
                    Protocol.TCP, PortState.OPEN);
            assertEquals("redis", detection.service().name());
            assertEquals(Confidence.HIGH, detection.service().confidence());
            assertTrue(detection.evidence().contains("+PONG"));
        } catch (BindException e) {
            Assumptions.abort("port 6379 is already in use");
        }
    }

    @Test
    void singleSslRequestAnswerIsNotHighConfidence() throws Exception {
        // One 'N' byte alone is not protocol proof: a genuine server must also
        // answer a follow-up startup packet with an ErrorResponse.
        try (var server = TestServers.responseServer(5432, new byte[]{'N'})) {
            ServiceDetector.Detection detection = detector.detect(loopback(), 5432,
                    Protocol.TCP, PortState.OPEN);
            assertEquals("postgresql", detection.service().name());
            assertEquals(Confidence.LOW, detection.service().confidence(), detection.evidence());
            assertTrue(detection.evidence().contains("SSLRequest"));
        } catch (BindException e) {
            Assumptions.abort("port 5432 is already in use");
        }
    }

    @Test
    void skippedWhenPortIsNotOpen() throws Exception {
        ServiceDetector.Detection detection = detector.detect(loopback(), 6550,
                Protocol.TCP, PortState.CLOSED);
        assertEquals(ServiceInfo.UNKNOWN.name(), detection.service().name());
        assertTrue(detection.evidence().contains("requires an open port"));
    }

    @Test
    void udpDetectionIsPortBasedOnly() throws Exception {
        ServiceDetector.Detection detection = detector.detect(loopback(), 161,
                Protocol.UDP, PortState.OPEN);
        assertEquals("snmp", detection.service().name());
        assertEquals(Confidence.LOW, detection.service().confidence());
        assertTrue(detection.evidence().contains("UDP"));
    }
}
