package com.nps.detection;

import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.Target;
import com.nps.support.TestServers;
import com.nps.support.TlsFixtures;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLServerSocket;
import java.net.InetAddress;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GenericTlsDetectionTest {

    private static final ServiceDetector DETECTOR = new ServiceDetector(500, 1200);

    @BeforeAll
    static void requireKeytool() {
        Assumptions.assumeTrue(TlsFixtures.available(), "keytool is unavailable");
    }

    @Test
    void identifiesTlsOnAnEphemeralPortWithoutRelyingOnThePortNumber() throws Exception {
        Path keystore = TlsFixtures.keystore("valid", "CN=localhost",
                "dns:localhost,ip:127.0.0.1", 3650, null);
        try (SSLServerSocket server = TestServers.tlsServer(keystore, TlsFixtures.PASSWORD)) {
            Target target = new Target("localhost", "localhost",
                    InetAddress.getByName("127.0.0.1"));
            ServiceDetector.Detection detection = DETECTOR.detect(target, server.getLocalPort(),
                    Protocol.TCP, PortState.OPEN);
            assertTrue(detection.service().known(), detection.evidence());
            assertEquals("https", detection.service().name(), detection.evidence());
            assertTrue(detection.service().details().containsKey("tlsVersion"));
        }
    }
}
