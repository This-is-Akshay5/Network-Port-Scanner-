package com.nps.detection;

import com.nps.analysis.SecurityAnalyzer;
import com.nps.models.Confidence;
import com.nps.models.Finding;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanResult;
import com.nps.models.ScanTechnique;
import com.nps.models.ServiceInfo;
import com.nps.models.Target;
import com.nps.support.TestServers;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Service identity must come from protocol evidence, not from the port number.
 *
 * <p>Every fixture is a deterministic local server. The tests cover the negative
 * cases (an HTTP server on port 21 or 23, an SSH banner on port 5432, a generic
 * {@code -ERR} answer to a Redis PING, an invalid or missing PostgreSQL
 * SSLRequest follow-up) and the positive cases, and they check both the identity
 * and the resulting security findings.
 */
class ServiceProtocolValidationTest {

    private final ServiceDetector detector = new ServiceDetector(400, 500);

    private static Target loopback() throws IOException {
        return Target.of(InetAddress.getByName("127.0.0.1"));
    }

    private static ScanResult resultFor(ServiceDetector.Detection detection, int port)
            throws Exception {
        return new ScanResult(loopback(), port, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                PortState.OPEN, detection.service(), detection.evidence(), Instant.now(), 1,
                Confidence.HIGH, null);
    }

    private static boolean hasHighFinding(List<Finding> findings) {
        return findings.stream().anyMatch(f -> f.severity().name().equals("HIGH"));
    }

    /** A test body that may throw checked exceptions. */
    @FunctionalInterface
    interface Body {
        void accept(ServerSocket server) throws Exception;
    }

    private static void withServer(int port, TestServers.Script script, Body body)
            throws Exception {
        try (ServerSocket server = TestServers.scriptServer(port, script)) {
            body.accept(server);
        } catch (BindException e) {
            Assumptions.abort("port " + port + " is already in use");
        }
    }

    // ------------------------------------------------------------------
    // HTTP on unusual ports
    // ------------------------------------------------------------------

    @Test
    void httpServerOnFtpPortIsIdentifiedAsHttp() throws Exception {
        var http = TestServers.httpServer("nginx/1.25.3");
        try {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    http.getAddress().getPort(), 21, "ftp");
            assertEquals("http", detection.service().name(), detection.evidence());
            assertEquals(Confidence.HIGH, detection.service().confidence());
            List<Finding> findings = new SecurityAnalyzer().analyze(resultFor(detection, 21));
            assertFalse(findings.stream().anyMatch(f -> f.id().startsWith("NPS-002/")),
                    "an HTTP server on port 21 must not produce an FTP finding");
        } finally {
            http.stop(0);
        }
    }

    @Test
    void httpServerOnTelnetPortIsNotReportedAsTelnet() throws Exception {
        var http = TestServers.httpServer("nginx/1.25.3");
        try {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    http.getAddress().getPort(), 23, "telnet");
            assertEquals("http", detection.service().name(), detection.evidence());
            List<Finding> findings = new SecurityAnalyzer().analyze(resultFor(detection, 23));
            assertFalse(findings.stream().anyMatch(f -> f.id().startsWith("NPS-001/")),
                    "an identified HTTP service must not produce a Telnet finding");
        } finally {
            http.stop(0);
        }
    }

    // ------------------------------------------------------------------
    // SSH
    // ------------------------------------------------------------------

    @Test
    void sshBannerOnPostgresPortIsNotHighConfidencePostgres() throws Exception {
        withServer(5432, socket -> {
            socket.getOutputStream().write(
                    "SSH-2.0-OpenSSH_9.6p1\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        }, server -> {
            ServiceDetector.Detection detection = detector.detect(loopback(), 5432,
                    Protocol.TCP, PortState.OPEN);
            assertEquals("ssh", detection.service().name(), detection.evidence());
            assertEquals(Confidence.HIGH, detection.service().confidence(),
                    "the SSH identification string is the evidence, not the port");
            List<Finding> findings = new SecurityAnalyzer().analyze(resultFor(detection, 5432));
            assertFalse(findings.stream().anyMatch(f -> f.id().startsWith("NPS-031/")
                    && f.severity().name().equals("HIGH")),
                    "no high-confidence database finding without protocol evidence");
        });
    }

    @Test
    void malformedSshBannerStaysUnknown() throws Exception {
        withServer(2222, socket -> {
            socket.getOutputStream().write("SS H-2.0-nonsense\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        }, server -> {
            ServiceDetector.Detection detection = detector.detect(loopback(), 2222,
                    Protocol.TCP, PortState.OPEN);
            assertFalse(detection.service().name().equals("ssh"), detection.evidence());
            assertEquals(Confidence.LOW, detection.service().confidence());
        });
    }

    // ------------------------------------------------------------------
    // FTP, SMTP, POP3, IMAP, Telnet
    // ------------------------------------------------------------------

    @Test
    void validFtpGreetingIsIdentified() throws Exception {
        try (ServerSocket server = TestServers.scriptServer(0, socket -> {
            socket.getOutputStream().write("220 (vsFTPd 3.0.5)\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        })) {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    server.getLocalPort(), 21, "ftp");
            assertEquals("ftp", detection.service().name(), detection.evidence());
            assertEquals(Confidence.HIGH, detection.service().confidence());
        }
    }

    @Test
    void arbitraryBannerOnFtpPortIsNotFtp() throws Exception {
        try (ServerSocket server = TestServers.scriptServer(0, socket -> {
            socket.getOutputStream().write("HELLO WORLD\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        })) {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    server.getLocalPort(), 21, "ftp");
            assertNotEquals("ftp", detection.service().name(), detection.evidence());
            assertEquals("unknown", detection.service().name());
        }
    }

    @Test
    void validSmtpGreetingAndEhloAreIdentified() throws Exception {
        try (ServerSocket server = TestServers.scriptServer(0, socket -> {
            socket.getOutputStream().write("220 mail.example ESMTP Postfix\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            TestServers.readFully(socket, 5);
            socket.getOutputStream().write(
                    "250-mail.example\r\n250 SIZE 10240000\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        })) {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    server.getLocalPort(), 25, "smtp");
            assertEquals("smtp", detection.service().name(), detection.evidence());
            assertEquals(Confidence.HIGH, detection.service().confidence());
        }
    }

    @Test
    void ftpGreetingOnSmtpPortIsNotSmtp() throws Exception {
        try (ServerSocket server = TestServers.scriptServer(0, socket -> {
            socket.getOutputStream().write("220 (vsFTPd 3.0.5)\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        })) {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    server.getLocalPort(), 25, "smtp");
            assertNotEquals("smtp", detection.service().name(), detection.evidence());
            assertEquals("ftp", detection.service().name(), detection.evidence());
        }
    }

    @Test
    void pop3AndImapGreetingsAreIdentified() throws Exception {
        try (ServerSocket server = TestServers.scriptServer(0, socket -> {
            socket.getOutputStream().write("+OK POP3 ready\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        })) {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    server.getLocalPort(), 110, "pop3");
            assertEquals("pop3", detection.service().name(), detection.evidence());
        }
        try (ServerSocket server = TestServers.scriptServer(0, socket -> {
            socket.getOutputStream().write("* OK IMAP4rev1 ready\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        })) {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    server.getLocalPort(), 143, "imap");
            assertEquals("imap", detection.service().name(), detection.evidence());
        }
    }

    @Test
    void telnetRequiresProtocolEvidence() throws Exception {
        try (ServerSocket server = TestServers.scriptServer(0, socket -> {
            // A bare connection that sends a plain greeting is not proof of Telnet.
            socket.getOutputStream().write("WELCOME TO THE SERVER\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        })) {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    server.getLocalPort(), 23, "telnet");
            assertNotEquals("telnet", detection.service().name(), detection.evidence());
            assertEquals("unknown", detection.service().name());
        }
    }

    // ------------------------------------------------------------------
    // PostgreSQL
    // ------------------------------------------------------------------

    @Test
    void postgresSslAcceptWithTlsRecordIsHighConfidence() throws Exception {
        withServer(5432, socket -> {
            TestServers.readFully(socket, 8);
            socket.getOutputStream().write(new byte[]{'S', 0x16, 0x03, 0x03, 0x00, 0x05});
            socket.getOutputStream().flush();
        }, server -> {
            ServiceDetector.Detection detection = detector.detect(loopback(), 5432,
                    Protocol.TCP, PortState.OPEN);
            assertEquals("postgresql", detection.service().name(), detection.evidence());
            assertEquals(Confidence.HIGH, detection.service().confidence(), detection.evidence());
            assertEquals("S", detection.service().details().get("sslRequestResponse"));
        });
    }

    @Test
    void postgresSslRejectWithProtocolErrorIsHighConfidence() throws Exception {
        withServer(5432, socket -> {
            TestServers.readFully(socket, 8);
            socket.getOutputStream().write(new byte[]{'N'});
            socket.getOutputStream().flush();
            TestServers.readFully(socket, 8);
            socket.getOutputStream().write(errorResponse());
            socket.getOutputStream().flush();
        }, server -> {
            ServiceDetector.Detection detection = detector.detect(loopback(), 5432,
                    Protocol.TCP, PortState.OPEN);
            assertEquals("postgresql", detection.service().name(), detection.evidence());
            assertEquals(Confidence.HIGH, detection.service().confidence(), detection.evidence());
            assertEquals("true", detection.service().details().get("startupErrorResponse"));
        });
    }

    @Test
    void singleSslRejectByteIsNotHighConfidence() throws Exception {
        withServer(5432, socket -> {
            TestServers.readFully(socket, 8);
            socket.getOutputStream().write(new byte[]{'N'});
            socket.getOutputStream().flush();
        }, server -> {
            ServiceDetector.Detection detection = detector.detect(loopback(), 5432,
                    Protocol.TCP, PortState.OPEN);
            assertNotEquals(Confidence.HIGH, detection.service().confidence(),
                    detection.evidence());
            assertEquals("postgresql", detection.service().name());
        });
    }

    @Test
    void sslAcceptWithoutTlsIsNotHighConfidence() throws Exception {
        withServer(5432, socket -> {
            TestServers.readFully(socket, 8);
            socket.getOutputStream().write("SHELLO\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        }, server -> {
            ServiceDetector.Detection detection = detector.detect(loopback(), 5432,
                    Protocol.TCP, PortState.OPEN);
            assertNotEquals(Confidence.HIGH, detection.service().confidence(),
                    detection.evidence());
        });
    }

    @Test
    void unexpectedSslRequestAnswerIsRejected() throws Exception {
        withServer(5432, socket -> {
            TestServers.readFully(socket, 8);
            socket.getOutputStream().write(new byte[]{'X'});
            socket.getOutputStream().flush();
        }, server -> {
            ServiceDetector.Detection detection = detector.detect(loopback(), 5432,
                    Protocol.TCP, PortState.OPEN);
            assertFalse(detection.service().known(), detection.evidence());
        });
    }

    private static byte[] errorResponse() {
        // 'E', int32 length, 'S' severity, 'V' severity, 'C' SQLSTATE 08P01, 'M' message, terminator.
        byte[] severity = "SFATAL\0VFATAL\0C08P01\0Munsupported frontend protocol\0\0"
                .getBytes(StandardCharsets.US_ASCII);
        int length = severity.length + 4;
        byte[] message = new byte[length + 1];
        message[0] = 'E';
        message[1] = (byte) ((length >>> 24) & 0xFF);
        message[2] = (byte) ((length >>> 16) & 0xFF);
        message[3] = (byte) ((length >>> 8) & 0xFF);
        message[4] = (byte) (length & 0xFF);
        System.arraycopy(severity, 0, message, 5, severity.length);
        return message;
    }

    // ------------------------------------------------------------------
    // Redis
    // ------------------------------------------------------------------

    @Test
    void redisPongIsHighConfidence() throws Exception {
        try (ServerSocket server = TestServers.lineServer("PING", "+PONG\r\n", 6379)) {
            assertTrue(server.isBound());
            ServiceDetector.Detection detection = detector.detect(loopback(), 6379,
                    Protocol.TCP, PortState.OPEN);
            assertEquals("redis", detection.service().name(), detection.evidence());
            assertEquals(Confidence.HIGH, detection.service().confidence());
            assertEquals("true", detection.service().details().get("pingWithoutAuth"));
        } catch (BindException e) {
            Assumptions.abort("port 6379 is already in use");
        }
    }

    @Test
    void redisNoAuthIsHighConfidenceAndRequiresAuthentication() throws Exception {
        try (ServerSocket server = TestServers.lineServer("PING",
                "-NOAUTH Authentication required.\r\n", 6379)) {
            assertTrue(server.isBound());
            ServiceDetector.Detection detection = detector.detect(loopback(), 6379,
                    Protocol.TCP, PortState.OPEN);
            assertEquals("redis", detection.service().name(), detection.evidence());
            assertEquals("true", detection.service().details().get("authenticationRequired"));
            List<Finding> findings = new SecurityAnalyzer().analyze(resultFor(detection, 6379));
            assertTrue(findings.stream().anyMatch(f -> f.id().startsWith("NPS-044/")),
                    "an answered -NOAUTH is confirmed authentication evidence");
        } catch (BindException e) {
            Assumptions.abort("port 6379 is already in use");
        }
    }

    @Test
    void genericErrorReplyIsNotConfirmedRedis() throws Exception {
        try (ServerSocket server = TestServers.lineServer("PING", "-ERR bad request\r\n", 6379)) {
            assertTrue(server.isBound());
            ServiceDetector.Detection detection = detector.detect(loopback(), 6379,
                    Protocol.TCP, PortState.OPEN);
            assertNotEquals("redis", detection.service().name(),
                    "a generic -ERR must not identify Redis: " + detection.evidence());
            assertNotEquals(Confidence.HIGH, detection.service().confidence(),
                    "a generic -ERR must not confirm Redis");
            List<Finding> findings = new SecurityAnalyzer().analyze(resultFor(detection, 6379));
            assertFalse(hasHighFinding(findings),
                    "an unidentified service must not produce a HIGH finding: " + findings);
        } catch (BindException e) {
            Assumptions.abort("port 6379 is already in use");
        }
    }

    // ------------------------------------------------------------------
    // Truncated, empty and delayed answers
    // ------------------------------------------------------------------

    @Test
    void truncatedAndEmptyBannersStayUnknown() throws Exception {
        try (ServerSocket server = TestServers.silentServer()) {
            ServiceDetector.Detection detection = detector.detect(loopback(),
                    server.getLocalPort(), Protocol.TCP, PortState.OPEN);
            assertFalse(detection.service().known(), detection.evidence());
            assertEquals(Confidence.LOW, detection.service().confidence());
        }
        withServer(2222, socket -> {
            socket.getOutputStream().write(new byte[]{'S', 'S'});
            socket.getOutputStream().flush();
        }, server -> {
            ServiceDetector.Detection detection = detector.detect(loopback(), 2222,
                    Protocol.TCP, PortState.OPEN);
            assertFalse(detection.service().known(), detection.evidence());
            assertEquals("unknown", detection.service().name());
        });
    }

    @Test
    void closedPortIsNotDetected() throws Exception {
        ServiceDetector.Detection detection = detector.detect(loopback(), 65001,
                Protocol.TCP, PortState.CLOSED);
        assertEquals(ServiceInfo.UNKNOWN.name(), detection.service().name());
    }

    @Test
    void redisSpecificErrorTextIsOnlyLowConfidence() throws Exception {
        try (ServerSocket server = TestServers.lineServer("PING", "-ERR unknown command 'PING'\r\n",
                6379)) {
            assertTrue(server.isBound());
            ServiceDetector.Detection detection = detector.detect(loopback(), 6379,
                    Protocol.TCP, PortState.OPEN);
            // A Redis-specific error text is still only LOW confidence.
            assertEquals(Confidence.LOW, detection.service().confidence(), detection.evidence());
        } catch (BindException e) {
            Assumptions.abort("port 6379 is already in use");
        }
    }

    @Test
    void ftpGreetingWithoutMarkersIsMediumConfidence() throws Exception {
        try (ServerSocket server = TestServers.scriptServer(0, socket -> {
            socket.getOutputStream().write("220 ready\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        })) {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    server.getLocalPort(), 21, "ftp");
            assertEquals("ftp", detection.service().name(), detection.evidence());
            assertEquals(Confidence.MEDIUM, detection.service().confidence(),
                    "a 220 greeting without FTP markers is protocol evidence but not named");
        }
    }

    @Test
    void telnetNegotiationBytesAreRequiredForHighConfidence() throws Exception {
        try (ServerSocket server = TestServers.scriptServer(0, socket -> {
            // IAC DO ECHO, IAC WILL SUPPRESS_GO_AHEAD, then a login prompt.
            socket.getOutputStream().write(new byte[]{(byte) 0xFF, (byte) 0xFD, 0x01,
                    (byte) 0xFF, (byte) 0xFB, 0x03});
            socket.getOutputStream().write("\r\nlogin: ".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
        })) {
            ServiceDetector.Detection detection = detector.detectExpected(loopback(),
                    server.getLocalPort(), 23, "telnet");
            assertEquals("telnet", detection.service().name(), detection.evidence());
            assertEquals(Confidence.HIGH, detection.service().confidence(), detection.evidence());
        }
    }
}
