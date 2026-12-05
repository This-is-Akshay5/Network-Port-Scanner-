package com.nps.analysis;

import com.nps.models.Confidence;
import com.nps.models.Finding;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanResult;
import com.nps.models.ScanTechnique;
import com.nps.models.ServiceInfo;
import com.nps.models.Severity;
import com.nps.models.Target;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityAnalyzerTest {

    private static final Instant NOW = Instant.parse("2026-12-02T00:00:00Z");
    private final SecurityAnalyzer analyzer = new SecurityAnalyzer(
            Clock.fixed(NOW, ZoneOffset.UTC));

    private static ScanResult result(int port, String service, PortState state,
                                     Map<String, String> details) throws Exception {
        return result(port, service, state, details, Confidence.HIGH);
    }

    private static ScanResult result(int port, String service, PortState state,
                                     Map<String, String> details, Confidence confidence)
            throws Exception {
        Target target = Target.of(InetAddress.getByName("192.168.1.10"));
        ServiceInfo info = service == null ? ServiceInfo.UNKNOWN
                : new ServiceInfo(service, service, null, "", confidence, details);
        return new ScanResult(target, port, Protocol.TCP, ScanTechnique.TCP_CONNECT, state, info,
                "test evidence", NOW, 1, Confidence.HIGH, null);
    }

    private static ScanResult udpResult(int port, String service, PortState state,
                                       Map<String, String> details) throws Exception {
        Target target = Target.of(InetAddress.getByName("192.168.1.10"));
        ServiceInfo info = service == null ? ServiceInfo.UNKNOWN
                : new ServiceInfo(service, service, null, "", Confidence.HIGH, details);
        return new ScanResult(target, port, Protocol.UDP, ScanTechnique.UDP, state, info,
                "udp evidence", NOW, 1, Confidence.HIGH, null);
    }

    private static boolean has(List<Finding> findings, String id) {
        return findings.stream().anyMatch(f -> f.id().startsWith(id + "/"));
    }

    private static Finding find(List<Finding> findings, String id) {
        return findings.stream().filter(f -> f.id().startsWith(id + "/")).findFirst().orElseThrow();
    }

    @Test
    void flagsTelnetAsHighWhenConfirmed() throws Exception {
        List<Finding> findings = analyzer.analyze(result(23, "telnet", PortState.OPEN, Map.of()));
        assertTrue(has(findings, "NPS-001"));
        Finding finding = find(findings, "NPS-001");
        assertEquals(Severity.HIGH, finding.severity());
        assertEquals(Confidence.HIGH, finding.confidence());
        assertTrue(finding.remediation().toLowerCase().contains("ssh"));
        assertTrue(finding.id().contains("192.168.1.10:23"));
        assertTrue(finding.evidence().contains("category=service_exposure_confirmed"));
    }

    @Test
    void confirmedDatabaseServiceIsHighButPortAloneIsNot() throws Exception {
        List<Finding> confirmed = analyzer.analyze(result(3306, "mysql", PortState.OPEN, Map.of()));
        assertTrue(has(confirmed, "NPS-030"));
        assertEquals(Severity.HIGH, find(confirmed, "NPS-030").severity());

        // The same port running an unrelated, confirmed HTTP service must not be
        // reported as a confirmed database exposure.
        List<Finding> unrelated = analyzer.analyze(result(3306, "http", PortState.OPEN, Map.of()));
        assertFalse(has(unrelated, "NPS-030"), "port 3306 alone cannot prove a database");
        assertTrue(has(unrelated, "NPS-003"));

        // A port-only label keeps the rule but drops to LOW severity/confidence.
        List<Finding> inferred = analyzer.analyze(
                result(3306, "mysql", PortState.OPEN, Map.of(), Confidence.LOW));
        Finding finding = find(inferred, "NPS-030");
        assertEquals(Severity.LOW, finding.severity());
        assertEquals(Confidence.LOW, finding.confidence());
        assertTrue(finding.evidence().contains("category=port_only_inference"));
        assertTrue(finding.title().contains("unconfirmed"));
    }

    @Test
    void dockerExposureRequiresAFingerprintAndNeverClaimsAdminAccess() throws Exception {
        List<Finding> confirmed = analyzer.analyze(result(2375, "docker", PortState.OPEN,
                Map.of("dockerApiVersion", "1.45")));
        assertEquals(Severity.HIGH, find(confirmed, "NPS-008").severity());
        assertTrue(find(confirmed, "NPS-008").explanation().contains("does not prove"));

        // A confirmed, different service on that port contradicts Docker outright.
        List<Finding> unrelated = analyzer.analyze(result(2375, "http", PortState.OPEN, Map.of()));
        assertFalse(has(unrelated, "NPS-008"),
                "confirmed HTTP evidence must suppress the Docker claim: " + unrelated);

        // An unconfirmed port label stays a potential exposure, never critical.
        List<Finding> inferred = analyzer.analyze(result(2375, "docker", PortState.OPEN,
                Map.of(), Confidence.LOW));
        assertEquals(Severity.MEDIUM, find(inferred, "NPS-008").severity());
        assertEquals(Confidence.LOW, find(inferred, "NPS-008").confidence());
        assertTrue(inferred.stream().noneMatch(f -> f.severity() == Severity.CRITICAL),
                "an unverified Docker port must never be critical: " + inferred);
    }

    @Test
    void unknownServiceOnAdminPortIsAPotentialExposure() throws Exception {
        List<Finding> findings = analyzer.analyze(result(445, null, PortState.OPEN, Map.of()));
        Finding finding = find(findings, "NPS-006");
        assertEquals(Severity.MEDIUM, finding.severity());
        assertEquals(Confidence.LOW, finding.confidence());
        assertTrue(finding.title().contains("unconfirmed"));
        assertTrue(finding.evidence().contains("port_only_inference"));

        List<Finding> telnet = analyzer.analyze(result(23, null, PortState.OPEN, Map.of()));
        Finding unverified = find(telnet, "NPS-001");
        assertEquals(Severity.MEDIUM, unverified.severity());
        assertEquals(Confidence.LOW, unverified.confidence());
    }

    @Test
    void flagsRedisAndConfirmedDocker() throws Exception {
        assertTrue(has(analyzer.analyze(result(6379, "redis", PortState.OPEN, Map.of())),
                "NPS-033"));
        assertTrue(has(analyzer.analyze(result(2375, "docker", PortState.OPEN, Map.of())),
                "NPS-008"));
    }

    @Test
    void flagsHttpButNotHttps() throws Exception {
        assertTrue(has(analyzer.analyze(result(8080, "http", PortState.OPEN, Map.of())),
                "NPS-003"));
        assertFalse(has(analyzer.analyze(result(8443, "https", PortState.OPEN,
                Map.of("tlsVersion", "TLSv1.3"))), "NPS-003"));
    }

    @Test
    void doesNotFlagClosedOrUnknownPorts() throws Exception {
        assertTrue(analyzer.analyze(result(23, "telnet", PortState.CLOSED, Map.of())).isEmpty());
        assertTrue(analyzer.analyze(result(12345, null, PortState.OPEN, Map.of())).isEmpty());
    }

    @Test
    void flagsExpiredCertificate() throws Exception {
        List<Finding> findings = analyzer.analyze(result(443, "https", PortState.OPEN,
                Map.of("certNotAfter", "2026-01-01T00:00:00Z", "tlsVersion", "TLSv1.2")));
        assertTrue(has(findings, "NPS-020"));
        assertEquals(Severity.HIGH, find(findings, "NPS-020").severity());
        assertTrue(find(findings, "NPS-020").evidence().contains("category=configuration_weakness_confirmed"));
    }

    @Test
    void flagsSoonExpiringCertificate() throws Exception {
        List<Finding> findings = analyzer.analyze(result(443, "https", PortState.OPEN,
                Map.of("certNotAfter", "2026-12-20T00:00:00Z", "tlsVersion", "TLSv1.2")));
        assertTrue(has(findings, "NPS-021"));
        assertFalse(has(findings, "NPS-020"));
    }

    @Test
    void flagsSelfSignedAndWeakTls() throws Exception {
        List<Finding> findings = analyzer.analyze(result(443, "https", PortState.OPEN,
                Map.of("certSelfSigned", "true", "tlsVersion", "TLSv1.1")));
        assertTrue(has(findings, "NPS-022"));
        assertTrue(has(findings, "NPS-023"));
    }

    @Test
    void unverifiedSelfSignedStatusProducesNoFinding() throws Exception {
        List<Finding> findings = analyzer.analyze(result(443, "https", PortState.OPEN,
                Map.of("certSelfSigned", "unknown", "tlsVersion", "TLSv1.3")));
        assertFalse(has(findings, "NPS-022"),
                "equal subject/issuer without signature verification is not proof");
    }

    @Test
    void flagsHostnameMismatchButNotUnknownTrust() throws Exception {
        List<Finding> mismatch = analyzer.analyze(result(443, "https", PortState.OPEN,
                Map.of("certHostnameMatch", "false", "certChainTrusted", "unknown",
                        "tlsVersion", "TLSv1.3")));
        assertTrue(has(mismatch, "NPS-024"));
        assertFalse(has(mismatch, "NPS-025"),
                "an unknown trust result must not become a finding");
    }

    @Test
    void flagsRdpSmbAndVncWhenConfirmed() throws Exception {
        assertTrue(has(analyzer.analyze(result(3389, "rdp", PortState.OPEN, Map.of())), "NPS-005"));
        assertTrue(has(analyzer.analyze(result(445, "microsoft-ds", PortState.OPEN, Map.of())),
                "NPS-006"));
        assertTrue(has(analyzer.analyze(result(5900, "vnc", PortState.OPEN, Map.of())), "NPS-011"));
    }

    @Test
    void summarizesSeverities() throws Exception {
        List<Finding> findings = analyzer.analyze(result(23, "telnet", PortState.OPEN, Map.of()));
        assertEquals("0 critical, 1 high, 0 medium, 0 low, 0 info",
                SecurityAnalyzer.summarize(findings));
        assertEquals("no findings", SecurityAnalyzer.summarize(List.of()));
    }

    @Test
    void protocolSpecificRulesDoNotFireOnTheWrongTransport() throws Exception {
        assertTrue(analyzer.analyze(udpResult(23, "telnet", PortState.OPEN, Map.of())).isEmpty(),
                "Telnet is TCP-only; UDP port 23 must not produce NPS-001");
        assertTrue(analyzer.analyze(udpResult(21, "ftp", PortState.OPEN, Map.of())).isEmpty());
        assertTrue(analyzer.analyze(udpResult(22, "ssh", PortState.OPEN, Map.of())).isEmpty());
        assertTrue(analyzer.analyze(udpResult(6379, "redis", PortState.OPEN, Map.of())).isEmpty());
        assertFalse(has(analyzer.analyze(result(161, "snmp", PortState.OPEN, Map.of())), "NPS-010"),
                "SNMP is UDP-only; TCP port 161 must not produce NPS-010");
        assertTrue(has(analyzer.analyze(udpResult(161, "snmp", PortState.OPEN, Map.of())),
                "NPS-010"));
    }

    @Test
    void dnsIsReportedOnBothTransportsWithProtocolEvidence() throws Exception {
        List<Finding> udp = analyzer.analyze(udpResult(53, "dns", PortState.OPEN, Map.of()));
        List<Finding> tcp = analyzer.analyze(result(53, "dns", PortState.OPEN, Map.of()));
        assertTrue(has(udp, "NPS-034"));
        assertTrue(has(tcp, "NPS-034"));
        assertTrue(find(udp, "NPS-034").evidence().contains("port 53/udp"));
        assertTrue(find(tcp, "NPS-034").evidence().contains("port 53/tcp"));
    }

    @Test
    void ntpIsUdpOnly() throws Exception {
        assertTrue(has(analyzer.analyze(udpResult(123, "ntp", PortState.OPEN, Map.of())),
                "NPS-035"));
        assertFalse(has(analyzer.analyze(result(123, "ntp", PortState.OPEN, Map.of())), "NPS-035"));
    }

    @Test
    void tlsFindingsRequireTcp() throws Exception {
        List<Finding> udp = analyzer.analyze(udpResult(443, "tls", PortState.OPEN,
                Map.of("tlsVersion", "TLSv1.1", "certExpired", "true")));
        assertTrue(udp.isEmpty(), "TLS findings must not be produced from a UDP result");
    }

    @Test
    void findingIdsAreUniquePerAddressAndPort() throws Exception {
        List<Finding> first = analyzer.analyze(result(23, "telnet", PortState.OPEN, Map.of()));
        List<Finding> second = analyzer.analyze(result(23, "telnet", PortState.OPEN, Map.of()));
        assertEquals(first.get(0).id(), second.get(0).id());
        assertFalse(first.get(0).id().contains("192.168.1.11"));
    }

    @Test
    void identifiedServiceDoesNotProveMissingAuthentication() throws Exception {
        List<Finding> identified = analyzer.analyze(result(6379, "redis", PortState.OPEN, Map.of()));
        Finding redis = find(identified, "NPS-033");
        assertFalse(redis.title().toLowerCase().contains("unauthenticated"),
                "identification alone must not claim absent authentication: " + redis);
        assertTrue(redis.explanation().contains("does not prove"));

        List<Finding> withoutFingerprint = analyzer.analyze(result(11211, "memcached",
                PortState.OPEN, Map.of()));
        assertTrue(withoutFingerprint.stream().noneMatch(f -> f.id().startsWith("NPS-042")),
                "without a stats response the analyzer cannot claim readable data");

        List<Finding> memcachedStats = analyzer.analyze(result(11211, "memcached", PortState.OPEN,
                Map.of("statsReadableWithoutAuth", "true")));
        Finding stats = find(memcachedStats, "NPS-042");
        assertEquals(Severity.HIGH, stats.severity());
        assertTrue(stats.evidence().contains("category=authentication_absent_confirmed"));
        assertTrue(stats.explanation().contains("stored data was not read"));
    }

    @Test
    void authenticationEvidenceKeepsExposureAndVulnerabilitySeparate() throws Exception {
        List<Finding> challenge = analyzer.analyze(result(2375, "docker", PortState.OPEN,
                Map.of("httpStatus", "401", "dockerApiVersion", "1.45")));
        assertEquals(Severity.INFO, find(challenge, "NPS-040").severity());
        assertTrue(find(challenge, "NPS-040").evidence()
                .contains("category=authentication_required_confirmed"));

        List<Finding> readOnly = analyzer.analyze(result(9200, "elasticsearch", PortState.OPEN,
                Map.of("httpStatus", "200 OK", "authAbsentForReadOnlyEndpoint", "true")));
        Finding auth = find(readOnly, "NPS-041");
        assertEquals(Severity.HIGH, auth.severity());
        assertTrue(auth.explanation().contains("only for that endpoint"));
        assertTrue(auth.evidence().contains("category=authentication_absent_confirmed"));

        List<Finding> redisPing = analyzer.analyze(result(6379, "redis", PortState.OPEN,
                Map.of("pingResponse", "+PONG", "pingWithoutAuth", "true")));
        Finding ping = find(redisPing, "NPS-043");
        assertEquals(Severity.MEDIUM, ping.severity());
        assertTrue(ping.explanation().contains("does not prove"));
        assertTrue(ping.evidence().contains("category=configuration_weakness_confirmed"));

        List<Finding> redisNoauth = analyzer.analyze(result(6379, "redis", PortState.OPEN,
                Map.of("pingResponse", "-NOAUTH Authentication required",
                        "authenticationRequired", "true")));
        assertTrue(find(redisNoauth, "NPS-044").evidence()
                .contains("category=authentication_required_confirmed"));
    }

    @Test
    void exposureMatrixNeverAssignsCriticalForIdentificationAlone() throws Exception {
        int[][] matrix = {{23, 21, 25, 22, 3389, 445, 5900, 2375, 6443, 9200, 6379, 3306, 5432}};
        for (int[] ports : matrix) {
            for (int port : ports) {
                for (PortState state : new PortState[]{PortState.OPEN}) {
                    List<Finding> findings = analyzer.analyze(result(port, null, state, Map.of()));
                    assertTrue(findings.stream().noneMatch(f -> f.severity() == Severity.CRITICAL),
                            "port " + port + " alone must not be critical: " + findings);
                    for (Finding finding : findings) {
                        if (finding.evidence().contains("category=port_only_inference")) {
                            assertEquals(Confidence.LOW, finding.confidence());
                            assertTrue(finding.severity() == Severity.MEDIUM
                                    || finding.severity() == Severity.LOW
                                    || finding.severity() == Severity.INFO);
                        }
                    }
                }
            }
        }
    }
}
