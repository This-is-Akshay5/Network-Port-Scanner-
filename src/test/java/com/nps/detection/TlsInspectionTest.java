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
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TLS inspection against local fixtures generated with keytool. No public host is
 * contacted and no JVM-wide security setting is modified.
 */
class TlsInspectionTest {

    private static final ServiceDetector DETECTOR = new ServiceDetector(600, 1500);

    @BeforeAll
    static void requireKeytool() {
        Assumptions.assumeTrue(TlsFixtures.available(),
                "keytool is unavailable, so TLS fixtures cannot be generated");
    }

    private static Target loopbackHost() throws Exception {
        return new Target("localhost", "localhost", InetAddress.getByName("127.0.0.1"));
    }

    private static X509Certificate certificate(Path keystore, String alias) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) {
            store.load(in, TlsFixtures.PASSWORD);
        }
        return (X509Certificate) store.getCertificate(alias);
    }

    @Test
    void inspectsValidSelfSignedCertificate() throws Exception {
        Path keystore = TlsFixtures.keystore("valid", "CN=localhost",
                "dns:localhost,ip:127.0.0.1", 3650, null);
        try (SSLServerSocket server = TestServers.tlsServer(keystore, TlsFixtures.PASSWORD)) {
            ServiceDetector.Detection detection = DETECTOR.detect(loopbackHost(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            assertTrue(detection.service().known(), detection.evidence());
            Map<String, String> details = detection.service().details();

            assertEquals("https", detection.service().name(), detection.evidence());
            assertTrue(details.get("tlsVersion").startsWith("TLS"), details.toString());
            assertNotNull(details.get("tlsCipher"));
            assertEquals("true", details.get("certSelfSigned"));
            assertEquals("false", details.get("certExpired"));
            assertEquals("false", details.get("certNotYetValid"));
            assertEquals("true", details.get("certHostnameMatch"));
            assertEquals("false", details.get("certChainTrusted"),
                    "a self-signed certificate is not trusted by the default trust store");
            assertTrue(details.get("tlsInspectionNote").contains("bypasses"),
                    "the inspection trust bypass must be disclosed");
            assertTrue(details.containsKey("tlsDeprecatedProtocols"));
            assertFalse(details.get("tlsDeprecatedProtocols").contains("TLSv1"),
                    "legacy protocols must not be claimed without a completed handshake: "
                            + details.get("tlsDeprecatedProtocols"));
        }
    }

    @Test
    void detectsExpiredCertificate() throws Exception {
        Path keystore = TlsFixtures.keystore("expired", "CN=localhost",
                "dns:localhost,ip:127.0.0.1", 1, "-400d");
        try (SSLServerSocket server = TestServers.tlsServer(keystore, TlsFixtures.PASSWORD)) {
            ServiceDetector.Detection detection = DETECTOR.detect(loopbackHost(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            assertTrue(detection.service().known(), detection.evidence());
            assertEquals("true", detection.service().details().get("certExpired"),
                    detection.evidence());
            assertTrue(detection.service().details().get("certNotAfter").compareTo(
                    java.time.Instant.now().toString()) < 0);
        }
    }

    @Test
    void detectsHostnameMismatch() throws Exception {
        Path keystore = TlsFixtures.keystore("mismatch", "CN=wrong.example",
                "dns:wrong.example", 3650, null);
        try (SSLServerSocket server = TestServers.tlsServer(keystore, TlsFixtures.PASSWORD)) {
            ServiceDetector.Detection detection = DETECTOR.detect(loopbackHost(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            assertTrue(detection.service().known(), detection.evidence());
            assertEquals("false", detection.service().details().get("certHostnameMatch"),
                    detection.evidence());
        }
    }

    @Test
    void matchesHostnamesAndIpSansAgainstRealCertificate() throws Exception {
        Path keystore = TlsFixtures.keystore("valid", "CN=localhost",
                "dns:localhost,ip:127.0.0.1", 3650, null);
        X509Certificate cert = certificate(keystore, "valid");
        assertTrue(HostnameMatcher.matches("localhost", cert));
        assertTrue(HostnameMatcher.matches("LOCALHOST.", cert));
        assertTrue(HostnameMatcher.matches("127.0.0.1", cert));
        assertFalse(HostnameMatcher.matches("example.com", cert));
        assertFalse(HostnameMatcher.matches("sub.localhost", cert));
    }

    @Test
    void detectsNotYetValidCertificate() throws Exception {
        Path keystore = TlsFixtures.keystore("future", "CN=localhost",
                "dns:localhost,ip:127.0.0.1", 3650, "+30d");
        try (SSLServerSocket server = TestServers.tlsServer(keystore, TlsFixtures.PASSWORD)) {
            ServiceDetector.Detection detection = DETECTOR.detect(loopbackHost(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            assertTrue(detection.service().known(), detection.evidence());
            Map<String, String> details = detection.service().details();
            assertEquals("true", details.get("certNotYetValid"), detection.evidence());
            assertEquals("false", details.get("certExpired"));
        }
    }

    @Test
    void missingSanIsReportedAndRevocationIsExplicitlyUnchecked() throws Exception {
        Path keystore = TlsFixtures.keystore("no-san", "CN=localhost", null, 3650, null);
        try (SSLServerSocket server = TestServers.tlsServer(keystore, TlsFixtures.PASSWORD)) {
            ServiceDetector.Detection detection = DETECTOR.detect(loopbackHost(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            Map<String, String> details = detection.service().details();
            assertEquals("false", details.get("certSanPresent"), details.toString());
            assertEquals("false", details.get("certRevocationChecked"),
                    "PKIX validation cannot claim revocation status");
        }
    }

    @Test
    void malformedTlsResponseIsHandledWithoutCrashing() throws Exception {
        byte[] garbage = {(byte) 0x16, 0x03, 0x01, (byte) 0xFF, (byte) 0xFF, 0x02, 0x00};
        try (var server = TestServers.responseServer(0, garbage)) {
            long started = System.nanoTime();
            ServiceDetector.Detection detection = DETECTOR.detect(loopbackHost(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            long elapsedMs = (System.nanoTime() - started) / 1_000_000L;
            assertNotEquals("https", detection.service().name(), detection.evidence());
            assertTrue(elapsedMs < 8_000, "a malformed handshake must not hang: " + elapsedMs + "ms");
        }
    }

    @Test
    void handshakeTimeoutIsBounded() throws Exception {
        try (var server = TestServers.silentServer()) {
            long started = System.nanoTime();
            ServiceDetector.Detection detection = DETECTOR.detect(loopbackHost(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            long elapsedMs = (System.nanoTime() - started) / 1_000_000L;
            assertTrue(elapsedMs < 10_000, "TLS inspection must honour its timeout: " + elapsedMs + "ms");
            assertNotEquals("https", detection.service().name(), detection.evidence());
        }
    }

    @Test
    void unsuitableTlsServerIsNotReportedAsHttps() throws Exception {
        // A silent plain TCP service must not be mistaken for TLS.
        try (var server = TestServers.silentServer()) {
            ServiceDetector.Detection detection = DETECTOR.detect(loopbackHost(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            assertNotEquals("https", detection.service().name(), detection.evidence());
        }
    }
}
