package com.nps.analysis;

import com.nps.models.AddressFamily;
import com.nps.models.Confidence;
import com.nps.models.Finding;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanResult;
import com.nps.models.Severity;
import com.nps.models.ServiceInfo;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Local security analysis.
 *
 * <p>Findings are derived only from observed scan evidence. No CVE identifiers
 * are invented, nothing is exploited, and an open port is never automatically
 * declared vulnerable.
 *
 * <p>Every finding records its evidence category in the evidence text:
 * <ol>
 *   <li>{@code confirmed_service} — a protocol probe or banner identified the service.</li>
 *   <li>{@code protocol_identified} — the protocol was identified without a version.</li>
 *   <li>{@code port_inferred} — only the port number suggests the service.</li>
 *   <li>{@code confirmed_weakness} — a configuration weakness was observed directly.</li>
 *   <li>{@code potential_exposure} — the port is reachable but the service is unverified.</li>
 * </ol>
 *
 * <p>A port assignment alone can never produce a HIGH-confidence finding: when the
 * service is only inferred from the port number, the severity is capped at MEDIUM
 * and the finding confidence is LOW.
 */
public final class SecurityAnalyzer {

    /** How strongly the reported condition is evidenced. */
    public enum EvidenceCategory {
        SERVICE_CONFIRMED,
        SERVICE_EXPOSURE_CONFIRMED,
        CLEARTEXT_TRANSPORT_CONFIRMED,
        AUTHENTICATION_REQUIRED_CONFIRMED,
        AUTHENTICATION_ABSENT_CONFIRMED,
        CONFIGURATION_WEAKNESS_CONFIRMED,
        POTENTIAL_EXPOSURE,
        PORT_ONLY_INFERENCE
    }

    private static final Set<String> DATABASE_SERVICES = Set.of(
            "mysql", "mariadb", "postgresql", "mssql", "oracle", "mongodb", "cassandra",
            "couchdb", "firebird", "db2");

    /** Transport each exposure rule applies to. A rule never fires on the wrong protocol. */
    private enum Transport {
        TCP,
        UDP,
        BOTH;

        boolean matches(Protocol protocol) {
            return switch (this) {
                case TCP -> protocol == Protocol.TCP;
                case UDP -> protocol == Protocol.UDP;
                case BOTH -> true;
            };
        }
    }

    /**
     * Protocol declaration for every exposure rule. Telnet, FTP, SSH, RDP, SMB,
     * Docker, Kubernetes, VNC, LDAP, mail, MQTT, AMQP, databases and cache/API
     * services are TCP services; SNMP and NTP are UDP; DNS and memcached support
     * both transports.
     */
    private static final Map<Integer, Transport> RULE_TRANSPORTS = Map.ofEntries(
            Map.entry(21, Transport.TCP),    // FTP
            Map.entry(22, Transport.TCP),    // SSH
            Map.entry(23, Transport.TCP),    // Telnet
            Map.entry(25, Transport.TCP),    // SMTP
            Map.entry(53, Transport.BOTH),   // DNS (RFC 1035 over UDP and TCP)
            Map.entry(110, Transport.TCP),   // POP3
            Map.entry(123, Transport.UDP),   // NTP (RFC 5905 over UDP)
            Map.entry(143, Transport.TCP),   // IMAP
            Map.entry(161, Transport.UDP),   // SNMP (RFC 3416 over UDP)
            Map.entry(389, Transport.TCP),   // LDAP
            Map.entry(445, Transport.TCP),   // SMB
            Map.entry(1433, Transport.TCP),  // MSSQL
            Map.entry(1521, Transport.TCP),  // Oracle
            Map.entry(1883, Transport.TCP),  // MQTT
            Map.entry(2375, Transport.TCP),  // Docker API
            Map.entry(3306, Transport.TCP),  // MySQL/MariaDB
            Map.entry(3389, Transport.TCP),  // RDP
            Map.entry(5672, Transport.TCP),  // AMQP
            Map.entry(5900, Transport.TCP),  // VNC
            Map.entry(5984, Transport.TCP),  // CouchDB
            Map.entry(6379, Transport.TCP),  // Redis
            Map.entry(6443, Transport.TCP),  // Kubernetes
            Map.entry(9042, Transport.TCP),  // Cassandra
            Map.entry(9200, Transport.TCP),  // Elasticsearch
            Map.entry(10250, Transport.TCP), // Kubelet
            Map.entry(11211, Transport.BOTH),// memcached
            Map.entry(15672, Transport.TCP), // AMQP management
            Map.entry(27017, Transport.TCP), // MongoDB
            Map.entry(27018, Transport.TCP));// MongoDB shard

    private final Clock clock;

    public SecurityAnalyzer() {
        this(Clock.systemUTC());
    }

    public SecurityAnalyzer(Clock clock) {
        this.clock = clock;
    }

    public List<Finding> analyze(ScanResult result) {
        List<Finding> findings = new ArrayList<>(4);
        if (result.state() != PortState.OPEN) {
            return findings;
        }
        Identity identity = identityOf(result);
        boolean tcp = result.protocol() == Protocol.TCP;
        int port = result.port();

        if (tcp || result.protocol() == Protocol.UDP) {
            exposure(findings, result, identity, "NPS-001", port, 23,
                    Set.of("telnet"), "Telnet service exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "Telnet transmits credentials and session data without encryption",
                    "Disable Telnet and use SSH with key-based authentication, or restrict access"
                            + " to a trusted management network.");
            exposure(findings, result, identity, "NPS-002", port, 21,
                    Set.of("ftp"), "FTP service exposed",
                    Severity.MEDIUM, Severity.LOW,
                    "FTP control data, including credentials, is not encrypted by default",
                    "Replace FTP with SFTP/SCP or FTPS and enforce TLS for all sessions.");
            exposure(findings, result, identity, "NPS-005", port, 3389,
                    Set.of("rdp", "ms-wbt-server"), "RDP service exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "Remote Desktop is reachable and is a frequent target for credential attacks",
                    "Require a VPN or bastion host for RDP, enforce Network Level Authentication"
                            + " and account lockout, and restrict the source addresses.");
            exposure(findings, result, identity, "NPS-006", port, 445,
                    Set.of("microsoft-ds", "smb"), "SMB service exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "SMB file sharing is reachable from the scanned network",
                    "Restrict SMB to trusted hosts, disable SMBv1 and require signing/encryption.");
            exposure(findings, result, identity, "NPS-007", port, 22,
                    Set.of("ssh"), "SSH service exposed",
                    Severity.INFO, Severity.INFO,
                    "SSH is reachable; this is expected but should be hardened",
                    "Use key-based authentication, disable password and root logins, and restrict"
                            + " source addresses where practical.");
            exposure(findings, result, identity, "NPS-008", port, 2375,
                    Set.of("docker"), "Docker engine API exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "The Docker engine API was identified on a reachable port. Identification"
                            + " does not prove that the API is unauthenticated; administrative"
                            + " access was not attempted",
                    "Never expose port 2375; bind to a unix socket or use mTLS on port 2376.");
            exposure(findings, result, identity, "NPS-009", port, 6443,
                    Set.of("kubernetes", "kube-apiserver"), "Kubernetes API server exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "A Kubernetes API port is reachable from the scanned network",
                    "Restrict control-plane endpoints to the cluster network and enforce"
                            + " authentication and authorization on every API server.");
            exposure(findings, result, identity, "NPS-009", port, 10250,
                    Set.of("kubernetes", "kubelet"), "Kubelet API exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "A kubelet port is reachable from the scanned network",
                    "Restrict kubelet endpoints to the cluster network and enable kubelet"
                            + " authentication and authorization.");
            exposure(findings, result, identity, "NPS-010", port, 161,
                    Set.of("snmp"), "SNMP service reachable",
                    Severity.MEDIUM, Severity.LOW,
                    "SNMP is reachable and is often deployed with default community strings",
                    "Disable SNMP where unused, otherwise use SNMPv3 with authentication and privacy.");
            exposure(findings, result, identity, "NPS-011", port, 5900,
                    Set.of("vnc", "rfb"), "VNC service exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "VNC is reachable and often protected by weak or absent authentication",
                    "Tunnel VNC through SSH or a VPN and require strong authentication.");
            exposure(findings, result, identity, "NPS-012", port, 389,
                    Set.of("ldap"), "Directory service exposed without TLS",
                    Severity.MEDIUM, Severity.LOW,
                    "An LDAP endpoint is reachable; plain LDAP is unencrypted",
                    "Use LDAPS (636) or StartTLS and restrict directory access to trusted networks.");
            exposure(findings, result, identity, "NPS-013", port, 110,
                    Set.of("pop3"), "Unencrypted mail service",
                    Severity.LOW, Severity.INFO,
                    "POP3 is reachable; clear-text authentication may be exposed",
                    "Require POP3S and disable clear-text authentication.");
            exposure(findings, result, identity, "NPS-013", port, 143,
                    Set.of("imap"), "Unencrypted mail service",
                    Severity.LOW, Severity.INFO,
                    "IMAP is reachable; clear-text authentication may be exposed",
                    "Require IMAPS and disable clear-text authentication.");
            exposure(findings, result, identity, "NPS-014", port, 25,
                    Set.of("smtp"), "SMTP service exposed",
                    Severity.LOW, Severity.INFO,
                    "SMTP is reachable; clear-text submission may leak credentials",
                    "Require STARTTLS, disable open relay behaviour and rate limit submission.");
            exposure(findings, result, identity, "NPS-015", port, 1883,
                    Set.of("mqtt"), "MQTT broker exposed without TLS",
                    Severity.MEDIUM, Severity.LOW,
                    "An unencrypted MQTT broker is reachable",
                    "Require authentication, use MQTT over TLS and restrict topic ACLs.");
            exposure(findings, result, identity, "NPS-016", port, 5672,
                    Set.of("amqp"), "AMQP broker exposed",
                    Severity.MEDIUM, Severity.LOW,
                    "An AMQP broker is reachable",
                    "Require authentication, disable the guest account and restrict access.");
            exposure(findings, result, identity, "NPS-016", port, 15672,
                    Set.of("rabbitmq-management"), "AMQP management interface exposed",
                    Severity.MEDIUM, Severity.LOW,
                    "An AMQP management interface is reachable",
                    "Require authentication and restrict the management interface to trusted hosts.");
            exposure(findings, result, identity, "NPS-017", port, 11211,
                    Set.of("memcached"), "Memcached service exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "Memcached is reachable. Memcached has no authentication layer by design,"
                            + " but reachability alone does not prove that data is readable",
                    "Bind memcached to localhost or a private network and block external access.");
            exposure(findings, result, identity, "NPS-018", port, 9200,
                    Set.of("elasticsearch"), "Elasticsearch HTTP API exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "An Elasticsearch HTTP endpoint is reachable",
                    "Enable security (authentication and TLS) and restrict the endpoint to trusted hosts.");
            exposure(findings, result, identity, "NPS-019", port, 5984,
                    Set.of("couchdb"), "Data store service exposed",
                    Severity.HIGH, Severity.LOW,
                    "A CouchDB HTTP API is reachable",
                    "Require authentication and encryption and restrict access to application hosts.");
            exposure(findings, result, identity, "NPS-019", port, 9042,
                    Set.of("cassandra"), "Data store service exposed",
                    Severity.HIGH, Severity.LOW,
                    "A Cassandra native-protocol port is reachable",
                    "Require authentication and encryption and restrict access to application hosts.");
            exposure(findings, result, identity, "NPS-033", port, 6379,
                    Set.of("redis"), "Redis service exposed",
                    Severity.HIGH, Severity.MEDIUM,
                    "Redis is reachable. This does not prove that authentication is disabled;"
                            + " an unauthenticated PING response only shows that one command was"
                            + " accepted",
                    "Require a password or ACLs, bind Redis to a private interface and"
                            + " disable dangerous commands for untrusted clients.");
            exposure(findings, result, identity, "NPS-030", port, 3306,
                    Set.of("mysql", "mariadb"), "Database service exposed",
                    Severity.HIGH, Severity.LOW,
                    "A MySQL/MariaDB listener is reachable from the scanned network",
                    "Restrict the database listener to application hosts or a private management"
                            + " network, require authentication and encrypt the connection.");
            exposure(findings, result, identity, "NPS-031", port, 5432,
                    Set.of("postgresql"), "Database service exposed",
                    Severity.HIGH, Severity.LOW,
                    "A PostgreSQL listener is reachable from the scanned network",
                    "Restrict the database listener to application hosts and require TLS.");
            exposure(findings, result, identity, "NPS-032", port, 1433,
                    Set.of("mssql"), "Database service exposed",
                    Severity.HIGH, Severity.LOW,
                    "A Microsoft SQL Server port is reachable from the scanned network",
                    "Restrict the database listener to application hosts and require encryption.");
            exposure(findings, result, identity, "NPS-032", port, 1521,
                    Set.of("oracle"), "Database service exposed",
                    Severity.HIGH, Severity.LOW,
                    "An Oracle listener port is reachable from the scanned network",
                    "Restrict the listener to application hosts and require encryption.");
            exposure(findings, result, identity, "NPS-032", port, 27017,
                    Set.of("mongodb"), "Database service exposed",
                    Severity.HIGH, Severity.LOW,
                    "A MongoDB listener is reachable from the scanned network",
                    "Enable authentication and TLS and restrict access to application hosts.");
            exposure(findings, result, identity, "NPS-032", port, 27018,
                    Set.of("mongodb"), "Database service exposed",
                    Severity.HIGH, Severity.LOW,
                    "A MongoDB shard listener is reachable from the scanned network",
                    "Enable authentication and TLS and restrict access to application hosts.");
            exposure(findings, result, identity, "NPS-034", port, 53,
                    Set.of("dns", "domain"), "DNS resolver reachable",
                    Severity.INFO, Severity.INFO,
                    "A DNS resolver is reachable; an open recursive resolver can be abused"
                            + " for amplification with spoofed source addresses",
                    "Restrict recursion to trusted clients and enable response-rate limiting.");
            exposure(findings, result, identity, "NPS-035", port, 123,
                    Set.of("ntp"), "NTP service reachable",
                    Severity.INFO, Severity.INFO,
                    "An NTP server is reachable; unpatched NTP daemons can be abused for"
                            + " traffic amplification",
                    "Restrict NTP to trusted clients, disable mode 6/7 queries and keep the"
                            + " daemon patched.");
        }

        authenticationEvidence(findings, result, identity);

        // A confirmed cleartext HTTP service is a configuration fact, not an inference.
        if (tcp && identity.confirmed() && "http".equals(identity.service())
                && !hasTls(result)) {
            findings.add(build(result, identity, "NPS-003", Severity.LOW,
                    EvidenceCategory.CLEARTEXT_TRANSPORT_CONFIRMED, "Unencrypted HTTP service",
                    "The peer answered an HTTP request in clear text",
                    "Enable HTTPS with a valid certificate and redirect HTTP clients to HTTPS.",
                    Confidence.HIGH));
        }

        findings.addAll(tlsFindings(result));
        return findings;
    }

    private static Identity identityOf(ScanResult result) {
        ServiceInfo service = result.service();
        if (service == null || !service.known() || "unknown".equalsIgnoreCase(service.name())) {
            return new Identity("unknown", Confidence.NONE, false);
        }
        Confidence confidence = service.confidence();
        boolean confirmed = confidence == Confidence.HIGH || confidence == Confidence.MEDIUM;
        return new Identity(service.name().toLowerCase(Locale.ROOT), confidence, confirmed);
    }

    private record Identity(String service, Confidence confidence, boolean confirmed) {
    }

    private static boolean hasTls(ScanResult result) {
        return result.service() != null && result.service().details().containsKey("tlsVersion");
    }

    /**
     * Adds an exposure rule when either the port number or the confirmed service
     * identity matches. The severity depends on which of the two it was.
     */
    private void exposure(List<Finding> findings, ScanResult result, Identity identity,
                          String rule, int port, int rulePort, Set<String> confirmedServices,
                          String title, Severity confirmedSeverity, Severity inferredSeverity,
                          String explanation, String remediation) {
        if (port != rulePort) {
            return;
        }
        Transport transport = RULE_TRANSPORTS.getOrDefault(rulePort, Transport.TCP);
        if (!transport.matches(result.protocol())) {
            return;
        }
        boolean confirmed = identity.confirmed() && confirmedServices.contains(identity.service());
        if (identity.confirmed() && !confirmed) {
            // A different service was positively identified on this port, so the
            // port number must not be turned into an inferred exposure.
            return;
        }
        Severity severity = confirmed ? confirmedSeverity : inferredSeverity;
        if (severity == null) {
            return;
        }
        EvidenceCategory category = confirmed
                ? EvidenceCategory.SERVICE_EXPOSURE_CONFIRMED : EvidenceCategory.PORT_ONLY_INFERENCE;
        String effectiveTitle = confirmed ? title
                : title + " (unconfirmed, port-based inference)";
        Confidence confidence = confirmed ? Confidence.HIGH : Confidence.LOW;
        String explanationText = confirmed ? explanation
                : explanation + ". The service on this port was not identified by any protocol"
                        + " probe, so this may be an unrelated service.";
        findings.add(build(result, identity, rule, severity, category, effectiveTitle,
                explanationText, remediation, confidence));
    }

    private Finding build(ScanResult result, Identity identity, String rule, Severity severity,
                          EvidenceCategory category, String title, String explanation,
                          String remediation, Confidence confidence) {
        String evidence = "category=" + category.name().toLowerCase(Locale.ROOT)
                + "; port " + result.port() + "/" + result.protocol().id() + " "
                + result.state().label()
                + "; service=" + (result.service() == null ? "unknown" : result.service().describe())
                + " (identity confidence " + identity.confidence() + ")";
        if (category == EvidenceCategory.PORT_ONLY_INFERENCE) {
            evidence += "; identity inferred from the port number only";
        }
        if (result.evidence() != null && !result.evidence().isBlank()) {
            evidence += " | " + result.evidence();
        }
        String id = rule + "/" + result.target().cleanAddressText() + ":" + result.port();
        return new Finding(id, severity, title, result.target(), result.port(),
                result.service() == null ? "unknown" : result.service().name(), evidence,
                explanation, confidence, remediation);
    }

    /**
     * Authentication evidence, only from read-only probes.
     *
     * <p>An identified service never implies absent authentication. A 401 answer
     * proves that authentication was required for that endpoint; a successful
     * read-only answer proves absence only for that endpoint, and a Redis PING
     * without AUTH is recorded as a limited configuration observation.
     */
    private void authenticationEvidence(List<Finding> findings, ScanResult result,
                                         Identity identity) {
        if (!identity.confirmed() || result.service() == null) {
            return;
        }
        Map<String, String> details = result.service().details();
        String service = identity.service();
        String httpStatus = details.getOrDefault("httpStatus", "");
        if (("docker".equals(service) || "elasticsearch".equals(service))
                && httpStatus.contains("401")) {
            findings.add(build(result, identity, "NPS-040", Severity.INFO,
                    EvidenceCategory.AUTHENTICATION_REQUIRED_CONFIRMED,
                    "Service requires authentication",
                    "A read-only HTTP probe to " + result.port() + " received status 401"
                            + " (authentication challenge). No credential was attempted",
                    "No action required for this observation; keep the endpoint on a trusted"
                            + " network and review its authentication policy separately.",
                    Confidence.HIGH));
            return;
        }
        if (("docker".equals(service) || "elasticsearch".equals(service))
                && "true".equals(details.get("authAbsentForReadOnlyEndpoint"))) {
            findings.add(build(result, identity, "NPS-041", Severity.HIGH,
                    EvidenceCategory.AUTHENTICATION_ABSENT_CONFIRMED,
                    "Unauthenticated read-only endpoint",
                    "A read-only HTTP request to " + result.port() + " succeeded without a"
                            + " credential challenge. This proves absence of authentication only"
                            + " for that endpoint; administrative endpoints were not tested",
                    "Require authentication and TLS for every endpoint and restrict the API to"
                            + " trusted hosts.", Confidence.HIGH));
            return;
        }
        if ("memcached".equals(service)
                && "true".equals(details.get("statsReadableWithoutAuth"))) {
            findings.add(build(result, identity, "NPS-042", Severity.HIGH,
                    EvidenceCategory.AUTHENTICATION_ABSENT_CONFIRMED,
                    "Memcached statistics readable without authentication",
                    "The 'stats' command returned data without authentication. Memcached has"
                            + " no authentication layer for that command; stored data was not read",
                    "Bind memcached to a private interface and block external access.",
                    Confidence.HIGH));
            return;
        }
        if ("redis".equals(service)
                && "true".equals(details.get("authenticationRequired"))) {
            findings.add(build(result, identity, "NPS-044", Severity.INFO,
                    EvidenceCategory.AUTHENTICATION_REQUIRED_CONFIRMED,
                    "Redis requires authentication",
                    "The server replied -NOAUTH to PING. No credential was attempted",
                    "No action required for this observation.", Confidence.HIGH));
            return;
        }
        if ("redis".equals(service)
                && "true".equals(details.get("pingWithoutAuth"))) {
            findings.add(build(result, identity, "NPS-043", Severity.MEDIUM,
                    EvidenceCategory.CONFIGURATION_WEAKNESS_CONFIRMED,
                    "Redis PING accepted without authentication",
                    "The server replied +PONG to PING without AUTH. This shows that PING needs"
                            + " no credential; it does not prove that data commands are unauthenticated",
                    "Require a password or ACLs, bind Redis to a private interface and verify"
                            + " access controls for data commands separately.", Confidence.HIGH));
        }
    }

    private List<Finding> tlsFindings(ScanResult result) {
        List<Finding> findings = new ArrayList<>(3);
        Map<String, String> details = result.service() == null
                ? Map.of() : result.service().details();
        if (details.isEmpty()) {
            return findings;
        }
        if (result.protocol() != Protocol.TCP) {
            // TLS and certificate fields only exist for a TCP handshake.
            return findings;
        }
        Identity identity = identityOf(result);
        String notAfter = details.get("certNotAfter");
        if (notAfter != null || "true".equalsIgnoreCase(details.get("certExpired"))) {
            Instant expiry = parseInstant(notAfter);
            Instant now = clock.instant();
            boolean expired = "true".equalsIgnoreCase(details.get("certExpired"))
                    || (expiry != null && expiry.isBefore(now));
            if (expired) {
                findings.add(tls(result, identity, "NPS-020", Severity.HIGH,
                        "TLS certificate expired",
                        "The certificate presented on port " + result.port() + " has expired"
                                + (notAfter == null ? "" : " (notAfter " + notAfter + ")"),
                        "Renew the certificate and automate renewal before it expires."));
            } else if (expiry != null && expiry.isBefore(now.plus(30, ChronoUnit.DAYS))) {
                findings.add(tls(result, identity, "NPS-021", Severity.MEDIUM,
                        "TLS certificate expiring soon",
                        "The certificate presented on port " + result.port() + " expires on "
                                + notAfter,
                        "Renew the certificate and verify automated renewal is configured."));
            }
        }
        if ("true".equalsIgnoreCase(details.get("certNotYetValid"))) {
            findings.add(tls(result, identity, "NPS-027", Severity.MEDIUM,
                    "TLS certificate not yet valid",
                    "The certificate presented on port " + result.port()
                            + " has a notBefore date in the future",
                    "Check the system clock and deploy a currently valid certificate."));
        }
        if ("true".equalsIgnoreCase(details.get("certSelfSigned"))) {
            findings.add(tls(result, identity, "NPS-022", Severity.MEDIUM,
                    "Self-signed TLS certificate",
                    "The certificate on port " + result.port()
                            + " is self-signed (issuer equals subject and its signature verifies"
                            + " with its own public key), so default clients will not trust it",
                    "Use a certificate issued by a trusted CA."));
        }
        if ("false".equalsIgnoreCase(details.get("certHostnameMatch"))) {
            findings.add(tls(result, identity, "NPS-024", Severity.MEDIUM,
                    "TLS certificate does not match the requested host",
                    "The certificate on port " + result.port()
                            + " has no subject alternative name matching the scanned host",
                    "Issue a certificate whose SAN entries cover the host names clients use."));
        }
        if ("false".equalsIgnoreCase(details.get("certServerAuthEku"))) {
            findings.add(tls(result, identity, "NPS-028", Severity.MEDIUM,
                    "TLS certificate is not valid for server authentication",
                    "The extended key usage of the certificate on port " + result.port()
                            + " does not include serverAuth, so clients that enforce EKU will"
                            + " reject it",
                    "Issue a certificate whose extended key usage includes serverAuth."));
        }
        if ("false".equalsIgnoreCase(details.get("certChainTrusted"))
                && !"true".equalsIgnoreCase(details.get("certSelfSigned"))) {
            findings.add(tls(result, identity, "NPS-025", Severity.MEDIUM,
                    "TLS certificate chain is not trusted",
                    "The certificate chain on port " + result.port()
                            + " does not validate against the local trust store",
                    "Serve the full chain from a publicly trusted CA."));
        }
        String deprecated = details.get("tlsDeprecatedProtocols");
        if (deprecated != null && !deprecated.isBlank() && !"none".equalsIgnoreCase(deprecated)
                && !deprecated.contains("blocked") && !deprecated.contains("refused")) {
            findings.add(tls(result, identity, "NPS-026", Severity.MEDIUM,
                    "Deprecated TLS protocol accepted",
                    "The service on port " + result.port() + " completed a handshake using "
                            + deprecated,
                    "Disable TLS 1.0/1.1 and SSLv3; require TLS 1.2 or newer."));
        }
        String version = details.get("tlsVersion");
        if (version != null && isDeprecated(version)) {
            findings.add(tls(result, identity, "NPS-023", Severity.MEDIUM,
                    "Weak TLS protocol negotiated",
                    "The service negotiated " + version
                            + ", which is deprecated and no longer considered secure",
                    "Disable TLS 1.0/1.1 and SSLv3; require TLS 1.2 or newer."));
        }
        return findings;
    }

    private Finding tls(ScanResult result, Identity identity, String rule, Severity severity,
                        String title, String explanation, String remediation) {
        return build(result, identity, rule, severity,
                EvidenceCategory.CONFIGURATION_WEAKNESS_CONFIRMED,
                title, explanation, remediation, Confidence.HIGH);
    }

    private static boolean isDeprecated(String protocol) {
        String lower = protocol.toLowerCase(Locale.ROOT);
        return lower.equals("tlsv1") || lower.equals("tlsv1.1") || lower.contains("sslv3");
    }

    private static Instant parseInstant(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(value.trim());
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Formats a finding severity distribution for the terminal summary. */
    public static String summarize(List<Finding> findings) {
        if (findings.isEmpty()) {
            return "no findings";
        }
        long critical = findings.stream().filter(f -> f.severity() == Severity.CRITICAL).count();
        long high = findings.stream().filter(f -> f.severity() == Severity.HIGH).count();
        long medium = findings.stream().filter(f -> f.severity() == Severity.MEDIUM).count();
        long low = findings.stream().filter(f -> f.severity() == Severity.LOW).count();
        long info = findings.stream().filter(f -> f.severity() == Severity.INFO).count();
        return critical + " critical, " + high + " high, " + medium + " medium, "
                + low + " low, " + info + " info";
    }

    /** Human readable age of a certificate expiry, used by the terminal output. */
    public static String expiryText(Map<String, String> details) {
        String notAfter = details.get("certNotAfter");
        if (notAfter == null) {
            return "";
        }
        Instant expiry = parseInstant(notAfter);
        if (expiry == null) {
            return "";
        }
        long days = Duration.between(Instant.now(), expiry).toDays();
        return days + " day(s)";
    }

    static boolean isIpv6(ScanResult result) {
        return result.target().family() == AddressFamily.IPV6;
    }
}
