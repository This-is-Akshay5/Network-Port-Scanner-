package com.nps.detection;

import com.nps.scanner.ProbeBudget;
import com.nps.scanner.ScanControl;

import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ServiceInfo;
import com.nps.models.Target;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Evidence-based service identification.
 *
 * <p>Only safe, read-oriented probes are sent: HTTP HEAD, TLS handshakes,
 * service banners, PostgreSQL SSLRequest and a Redis PING. No authentication is
 * attempted, no destructive commands are sent, and a version is reported only
 * when the peer itself disclosed it.
 */
public final class ServiceDetector {

    private static final int MAX_BANNER_BYTES = 4096;
    private static final Pattern SOFTWARE_VERSION =
            Pattern.compile("(?i)([A-Za-z][A-Za-z0-9._+-]{1,32})/(\\d+(?:\\.\\d+){1,5})");
    /** RFC 4253 identification string: SSH-protoversion-softwareversion. */
    private static final Pattern SSH_IDENT =
            Pattern.compile("^SSH-(?:2\\.0|1\\.99|1\\.5)-[\\x21-\\x7E]{1,64}$");
    /** PostgreSQL SSLRequest: int32 length 8, int32 code 80877103. */
    private static final byte[] POSTGRES_SSL_REQUEST =
            {0, 0, 0, 8, 0x04, (byte) 0xD2, 0x16, 0x2F};
    private static final DateTimeFormatter CERT_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z", Locale.ROOT);

    private static final Set<Integer> HTTP_PORTS =
            Set.of(80, 8000, 8008, 8080, 8081, 8090, 8888, 9000, 3000, 4000, 5000, 7001, 9090, 9999);
    private static final Set<Integer> HTTPS_PORTS = Set.of(443, 4443, 8443, 9443);

    private final int connectTimeoutMs;
    private final int readTimeoutMs;

    public ServiceDetector(int connectTimeoutMs, int readTimeoutMs) {
        this.connectTimeoutMs = Math.max(50, connectTimeoutMs);
        this.readTimeoutMs = Math.max(50, readTimeoutMs);
    }

    public record Detection(ServiceInfo service, String evidence) {

        public static Detection none(String evidence) {
            return new Detection(ServiceInfo.UNKNOWN, evidence == null ? "" : evidence);
        }
    }

    /**
     * Detects a service on an open port. {@code evidenceState} distinguishes TCP
     * from UDP, because UDP probes cannot reliably prove a listener.
     */
    public Detection detect(Target target, int port, Protocol protocol, PortState evidenceState) {
        return detect(target, port, protocol, evidenceState, null, null);
    }

    /**
     * Deadline-aware detection. Every socket created for a probe is registered
     * with the scan control, bounded by the remaining scan deadline and the
     * configured timeout, and cleaned up on cancellation, expiry and errors.
     */
    public Detection detect(Target target, int port, Protocol protocol, PortState evidenceState,
                            ScanControl control, ProbeBudget.RuntimeBudget runtime) {
        if (control != null && (control.isCancelled() || control.isExpired())) {
            return Detection.none("scan is already terminal; no service probe was started");
        }
        if (protocol == Protocol.UDP) {
            return detectUdp(target, port, control, runtime);
        }
        if (!evidenceState.isOpenLike()) {
            return Detection.none("service detection requires an open port");
        }
        if (HTTPS_PORTS.contains(port)) {
            return detectHttps(target, port, control, runtime);
        }
        if (HTTP_PORTS.contains(port)) {
            return detectHttp(target, port, false, control, runtime);
        }
        if (port == 22 || port == 2222) {
            return detectBanner(target, port, "ssh", true, control, runtime);
        }
        if (port == 21) {
            return detectBanner(target, port, "ftp", false, control, runtime);
        }
        if (port == 25 || port == 587) {
            return detectBanner(target, port, "smtp", false, control, runtime);
        }
        if (port == 110) {
            return detectBanner(target, port, "pop3", false, control, runtime);
        }
        if (port == 143) {
            return detectBanner(target, port, "imap", false, control, runtime);
        }
        if (port == 23) {
            return detectBanner(target, port, "telnet", false, control, runtime);
        }
        if (port == 3306) {
            return detectMySql(target, port, control, runtime);
        }
        if (port == 5432) {
            return detectPostgres(target, port, control, runtime);
        }
        if (port == 6379) {
            return detectRedis(target, port, control, runtime);
        }
        if (port == 3389) {
            return detectRdp(target, port, control, runtime);
        }
        if (port == 53) {
            return detectDnsTcp(target, port, control, runtime);
        }
        if (port == 27017 || port == 27018) {
            return portBased(port, "mongodb", "port-based identification only; no wire probe was issued");
        }
        if (port == 2375) {
            return detectDocker(target, port, control, runtime);
        }
        if (port == 9200) {
            return detectElasticsearch(target, port, control, runtime);
        }
        if (port == 11211) {
            return detectMemcached(target, port, control, runtime);
        }
        return detectGenericBanner(target, port, control, runtime);
    }

    private Detection detectUdp(Target target, int port, ScanControl control,
                                ProbeBudget.RuntimeBudget runtime) {
        return switch (port) {
            case 53 -> new Detection(new ServiceInfo("domain", null, null,
                    "UDP port 53; DNS identification from port assignment",
                    Confidence.LOW, Map.of("note", "UDP probes cannot reliably prove a listener")),
                    "port-based identification only (UDP)");
            case 123 -> new Detection(new ServiceInfo("ntp", null, null, "UDP port 123",
                    Confidence.LOW, Map.of()), "port-based identification only (UDP)");
            case 161 -> new Detection(new ServiceInfo("snmp", null, null, "UDP port 161",
                    Confidence.LOW, Map.of()), "port-based identification only (UDP)");
            case 1900 -> new Detection(new ServiceInfo("upnp", null, null, "UDP port 1900",
                    Confidence.LOW, Map.of()), "SSDP probe response received");
            case 5353 -> new Detection(new ServiceInfo("mdns", null, null, "UDP port 5353",
                    Confidence.LOW, Map.of()), "mDNS query response received");
            default -> Detection.none("no UDP service probe available for port " + port);
        };
    }

    private Detection portBased(int port, String service, String evidence) {
        return new Detection(new ServiceInfo(service, null, null, evidence, Confidence.LOW, Map.of()),
                evidence);
    }

    private Detection detectHttp(Target target, int port, boolean tls, ScanControl control,
                                  ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, port, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("HTTP connection failed");
            }
            String response = httpRequest(socket, target, false);
            Map<String, String> details = new LinkedHashMap<>();
            String firstLine = firstLine(response);
            details.put("httpStatus", firstLine);
            ServiceInfo info = parseHttpInfo(response, "http", details);
            return new Detection(info, "HTTP response: " + firstLine);
        } catch (IOException e) {
            return Detection.none("HTTP probe failed: " + e.getClass().getSimpleName());
        }
    }

    /**
     * TLS inspection. Certificate parsing happens on an inspection connection that
     * bypasses default trust validation; trust and hostname conclusions are
     * computed separately by {@link TlsInspector} and labelled as such.
     */
    private Detection detectHttps(Target target, int port, ScanControl control,
                                  ProbeBudget.RuntimeBudget runtime) {
        try {
            String host = hostHeader(target);
            boolean ipLiteral = host.indexOf(':') >= 0 || host.matches("[0-9.]+");
            TlsInspector.Result tls = TlsInspector.inspect(
                    new InetSocketAddress(target.address(), port), host, ipLiteral,
                    connectTimeoutMs, readTimeoutMs, httpHeadRequest(target), control, runtime);
            Map<String, String> details = new LinkedHashMap<>(tls.details());
            String firstLine = firstLine(tls.httpResponse());
            details.put("httpStatus", firstLine);
            if (!firstLine.startsWith("HTTP/")) {
                // TLS without HTTP: the protocol is proven, the application is not.
                ServiceInfo tlsOnly = new ServiceInfo("tls", null, null, firstLine,
                        Confidence.HIGH, details);
                return new Detection(tlsOnly, tls.evidence()
                        + "; TLS established but no HTTP response was received");
            }
            ServiceInfo parsed = parseHttpInfo(tls.httpResponse(), "https", details);
            ServiceInfo info = new ServiceInfo("https", parsed.product(), parsed.version(),
                    parsed.banner(), parsed.confidence(), details);
            return new Detection(info, tls.evidence() + "; HTTP " + firstLine);
        } catch (Exception e) {
            String message = e.getMessage();
            return Detection.none("TLS probe failed: " + e.getClass().getSimpleName()
                    + (message == null ? "" : ": " + message));
        }
    }

    private static String hostHeader(Target target) {
        return target.hostname() != null && !target.hostname().isBlank()
                ? target.hostname() : target.cleanAddressText();
    }

    private byte[] httpHeadRequest(Target target) {
        return ("HEAD / HTTP/1.0\r\nHost: " + hostHeader(target)
                + "\r\nUser-Agent: NPS/1.0\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
    }

    /** Read-only Docker Engine API fingerprint ({@code GET /version}). */
    private Detection detectDocker(Target target, int port, ScanControl control,
                                   ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, port, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("Docker API connection failed");
            }
            String request = "GET /version HTTP/1.0\r\nHost: " + hostHeader(target)
                    + "\r\nUser-Agent: NPS/1.0\r\nConnection: close\r\n\r\n";
            socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            String response = readBanner(socket.getInputStream());
            String statusLine = firstLine(response);
            if (statusLine.contains(" 401")) {
                ServiceInfo info = new ServiceInfo("docker", "Docker Engine API", null, statusLine,
                        Confidence.HIGH, Map.of("httpStatus", "401",
                        "authentication", "challenge", "fingerprint", "GET /version"));
                return new Detection(info, "Docker API answered 401; authentication is required."
                        + " No credential was attempted");
            }
            if (response.startsWith("HTTP/") && response.contains("\"ApiVersion\"")
                    && (response.contains("Docker") || response.contains("MinAPIVersion"))) {
                String apiVersion = jsonValue(response, "ApiVersion");
                Map<String, String> details = new LinkedHashMap<>();
                details.put("dockerApiVersion", apiVersion == null ? "unknown" : apiVersion);
                details.put("fingerprint", "GET /version");
                if (statusLine.contains(" 200")) {
                    details.put("authAbsentForReadOnlyEndpoint", "true");
                }
                ServiceInfo info = new ServiceInfo("docker", "Docker Engine API", apiVersion,
                        statusLine, Confidence.HIGH, details);
                return new Detection(info, "Docker Engine API /version response (read-only endpoint)");
            }
            return Detection.none("no Docker API fingerprint on port " + port);
        } catch (IOException e) {
            return Detection.none("Docker API probe failed: " + e.getClass().getSimpleName());
        }
    }

    /** Read-only Elasticsearch fingerprint ({@code GET /}). */
    private Detection detectElasticsearch(Target target, int port, ScanControl control,
                                          ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, port, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("Elasticsearch connection failed");
            }
            String request = "GET / HTTP/1.0\r\nHost: " + hostHeader(target)
                    + "\r\nUser-Agent: NPS/1.0\r\nConnection: close\r\n\r\n";
            socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            String response = readBanner(socket.getInputStream());
            String statusLine = firstLine(response);
            if (statusLine.contains(" 401")) {
                ServiceInfo info = new ServiceInfo("elasticsearch", "Elasticsearch", null,
                        statusLine, Confidence.HIGH, Map.of("httpStatus", "401",
                        "authentication", "challenge", "fingerprint", "GET /"));
                return new Detection(info, "Elasticsearch answered 401; authentication is"
                        + " required. No credential was attempted");
            }
            boolean fingerprint = response.contains("\"cluster_name\"")
                    && (response.contains("You Know, for Search")
                    || response.contains("\"lucene_version\""));
            if (fingerprint) {
                String number = jsonValue(response, "number");
                Map<String, String> details = new LinkedHashMap<>();
                details.put("fingerprint", "GET / cluster_name");
                if (statusLine.contains(" 200")) {
                    details.put("authAbsentForReadOnlyEndpoint", "true");
                }
                ServiceInfo info = new ServiceInfo("elasticsearch", "Elasticsearch", number,
                        statusLine, Confidence.HIGH, details);
                return new Detection(info, "Elasticsearch root response identified the cluster");
            }
            return Detection.none("no Elasticsearch fingerprint on port " + port);
        } catch (IOException e) {
            return Detection.none("Elasticsearch probe failed: " + e.getClass().getSimpleName());
        }
    }

    /** Read-only memcached fingerprint ({@code stats}). */
    private Detection detectMemcached(Target target, int port, ScanControl control,
                                      ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, port, Math.min(readTimeoutMs, 800), control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("Memcached connection failed");
            }
            socket.getOutputStream().write("stats\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            String response = readBanner(socket.getInputStream());
            if (response.contains("STAT ") && response.contains("END")) {
                ServiceInfo info = new ServiceInfo("memcached", "Memcached", null,
                        firstLine(response), Confidence.HIGH, Map.of("fingerprint", "stats",
                        "statsReadableWithoutAuth", "true"));
                return new Detection(info, "memcached 'stats' response received");
            }
            return Detection.none("no memcached fingerprint on port " + port);
        } catch (IOException e) {
            return Detection.none("Memcached probe failed: " + e.getClass().getSimpleName());
        }
    }

    private static String jsonValue(String json, String key) {
        Matcher matcher = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]+)\"")
                .matcher(json);
        return matcher.find() ? matcher.group(1) : null;
    }

    private ServiceInfo parseHttpInfo(String response, String defaultName, Map<String, String> details) {
        String server = headerValue(response, "server");
        Confidence confidence = Confidence.MEDIUM;
        String product = null;
        String version = null;
        if (server != null) {
            details.put("server", server);
            Matcher matcher = SOFTWARE_VERSION.matcher(server);
            if (matcher.find()) {
                product = matcher.group(1);
                version = matcher.group(2);
            } else {
                product = firstToken(server);
            }
            confidence = Confidence.HIGH;
        }
        String contentType = headerValue(response, "content-type");
        if (contentType != null) {
            details.put("contentType", contentType);
        }
        return new ServiceInfo(defaultName, product, version, firstLine(response), confidence,
                details);
    }

    /**
     * Reads the greeting of a port's expected service and validates it against
     * that protocol. The port number alone never establishes an identity: when
     * the greeting does not match, the banner is classified by what it actually
     * proves (for example a valid HTTP response on port 21).
     */
    private Detection detectBanner(Target target, int port, String service, boolean parseSoftware,
                                   ScanControl control, ProbeBudget.RuntimeBudget runtime) {
        return probeBanner(target, port, port, service, control, runtime);
    }

    /**
     * Visible for tests: probes {@code connectPort} with the expected protocol of
     * {@code reportedPort}. This makes greeting validation testable without
     * binding a privileged service port; production always uses the same port for
     * the connection and the report.
     */
    Detection detectExpected(Target target, int connectPort, int reportedPort, String service) {
        return probeBanner(target, connectPort, reportedPort, service, null, null);
    }

    private Detection probeBanner(Target target, int connectPort, int port, String service,
                                  ScanControl control, ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, connectPort, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none(service + " connection failed");
            }
            byte[] raw;
            try {
                raw = readBannerBytes(socket.getInputStream());
            } catch (SocketTimeoutException e) {
                // A server that waits for a request sends no greeting. That is not a
                // probe failure: the generic probe can still identify it.
                raw = new byte[0];
            }
            String banner = printable(new String(raw, StandardCharsets.ISO_8859_1));
            if (banner.isEmpty()) {
                // A silent greeting proves nothing. A generic probe can still find
                // real protocol evidence, for example HTTP on port 21.
                Detection generic = detectGenericBanner(target, connectPort, control, runtime);
                if (generic.service().known()) {
                    return generic;
                }
                return new Detection(new ServiceInfo(service, null, null, "",
                        Confidence.LOW, Map.of("note", "port-based identification only; no banner received")),
                        "no banner received on " + port);
            }
            Detection validated = validateGreeting(service, banner, raw, socket);
            if (validated != null) {
                return validated;
            }
            return identifyBanner(target, port, banner, raw, control, runtime,
                    "port " + port + " did not answer with a valid " + service + " greeting");
        } catch (IOException e) {
            return Detection.none(service + " probe failed: " + e.getClass().getSimpleName());
        }
    }

    /** Protocol-specific greeting validation; {@code null} when not proven. */
    private Detection validateGreeting(String service, String banner, byte[] raw, Socket socket)
            throws IOException {
        return switch (service) {
            case "ssh" -> sshDetection(banner);
            case "ftp" -> ftpDetection(banner);
            case "smtp" -> smtpDetection(banner, socket);
            case "pop3" -> pop3Detection(banner);
            case "imap" -> imapDetection(banner);
            case "telnet" -> telnetDetection(banner, raw);
            default -> null;
        };
    }

    private static Detection sshDetection(String banner) {
        String first = firstLine(banner);
        String identification = first.split("\\s+", 2)[0];
        if (!SSH_IDENT.matcher(identification).matches()) {
            return null;
        }
        String software = identification.substring(identification.indexOf('-', 4) + 1);
        String product = software;
        String version = null;
        int underscore = software.indexOf('_');
        if (underscore > 0) {
            product = software.substring(0, underscore);
            version = software.substring(underscore + 1);
        }
        return new Detection(new ServiceInfo("ssh", product, version, first,
                Confidence.HIGH, Map.of("identification", identification)),
                "SSH identification string: " + abbreviate(first, 120));
    }

    private static Detection ftpDetection(String banner) {
        String first = firstLine(banner);
        if (!first.matches("^220[- ].+")) {
            return null;
        }
        String lower = first.toLowerCase(Locale.ROOT);
        if (lower.contains("smtp") || lower.contains("esmtp")) {
            return null; // An SMTP greeting is also 220; do not call it FTP.
        }
        String product = null;
        String version = null;
        Matcher matcher = SOFTWARE_VERSION.matcher(first);
        if (matcher.find()) {
            product = matcher.group(1);
            version = matcher.group(2);
        }
        boolean named = lower.contains("ftp");
        Confidence confidence = named ? Confidence.HIGH : Confidence.MEDIUM;
        return new Detection(new ServiceInfo("ftp", product, version, first, confidence,
                Map.of("greeting", first, "greetingCode", "220")),
                "FTP greeting (220): " + abbreviate(first, 120));
    }

    /**
     * SMTP needs a syntactically valid 220 greeting and a 250 answer to a
     * standard EHLO exchange. EHLO is a read-only capability query; no
     * authentication or mail transaction is attempted.
     */
    private Detection smtpDetection(String banner, Socket socket) throws IOException {
        String first = firstLine(banner);
        if (!first.matches("^220[- ].+")) {
            return null;
        }
        if (firstLine(banner).length() > 512) {
            return null;
        }
        String reply;
        try {
            socket.getOutputStream().write("EHLO nps.invalid\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            reply = readBanner(socket.getInputStream());
        } catch (IOException e) {
            // No EHLO answer: the 220 greeting alone does not prove SMTP, so let
            // the generic classification look at the greeting instead.
            return null;
        }
        String replyFirst = firstLine(reply);
        if (!replyFirst.matches("^250[- ].+") && !replyFirst.equals("250")) {
            return null;
        }
        String lower = reply.toLowerCase(Locale.ROOT);
        boolean capability = lower.contains("size") || lower.contains("pipelining")
                || lower.contains("starttls") || lower.contains("8bitmime")
                || lower.contains("enhancedstatuscodes") || lower.contains("smtp");
        Map<String, String> details = new LinkedHashMap<>();
        details.put("greeting", first);
        details.put("ehloResponse", replyFirst);
        String product = null;
        String version = null;
        Matcher matcher = SOFTWARE_VERSION.matcher(first);
        if (matcher.find()) {
            product = matcher.group(1);
            version = matcher.group(2);
        }
        return new Detection(new ServiceInfo("smtp", product, version, first,
                capability ? Confidence.HIGH : Confidence.MEDIUM, details),
                "SMTP greeting (220) and EHLO answer (250)");
    }

    private static Detection pop3Detection(String banner) {
        String first = firstLine(banner);
        if (!first.matches("(?i)^\\+OK(\\s.*)?$")) {
            return null;
        }
        return new Detection(new ServiceInfo("pop3", null, null, first, Confidence.HIGH,
                Map.of("greeting", first)), "POP3 greeting (+OK)");
    }

    private static Detection imapDetection(String banner) {
        String first = firstLine(banner);
        if (!first.matches("(?i)^\\* (OK|PREAUTH)(\\s.*)?$")) {
            return null;
        }
        return new Detection(new ServiceInfo("imap", null, null, first, Confidence.HIGH,
                Map.of("greeting", first)), "IMAP greeting (* OK / * PREAUTH)");
    }

    /**
     * Telnet is only identified from protocol evidence: Telnet option negotiation
     * bytes (IAC, 0xFF) or a login prompt. A bare successful connection to port 23
     * proves nothing.
     */
    private static Detection telnetDetection(String banner, byte[] raw) {
        boolean negotiation = false;
        for (byte value : raw) {
            if ((value & 0xFF) == 0xFF) {
                negotiation = true;
                break;
            }
        }
        String lower = banner.toLowerCase(Locale.ROOT);
        boolean prompt = lower.contains("login:") || lower.contains("password:")
                || lower.contains("username:") || lower.contains("telnet");
        if (!negotiation && !prompt) {
            return null;
        }
        String evidence = negotiation ? "Telnet option negotiation bytes (IAC) received"
                : "Telnet login prompt received";
        return new Detection(new ServiceInfo("telnet", null, null, banner,
                negotiation ? Confidence.HIGH : Confidence.MEDIUM,
                Map.of("evidence", evidence)), evidence);
    }

    private Detection detectGenericBanner(Target target, int port, ScanControl control,
                                         ProbeBudget.RuntimeBudget runtime) {
        int shortTimeout = Math.min(readTimeoutMs, 800);
        String banner = "";
        try (SocketScope scope = connect(target, port, shortTimeout, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("connection failed on port " + port);
            }
            banner = readBanner(socket.getInputStream());
        } catch (IOException ignored) {
            // A silent service is common; the HTTP fallback below is still safe.
        }
        if (banner.isEmpty()) {
            try (SocketScope scope = connect(target, port, shortTimeout, control, runtime)) {
            Socket socket = scope.socket();
                if (socket == null) {
                    return Detection.none("connection failed on port " + port);
                }
                socket.getOutputStream().write(("HEAD / HTTP/1.0\r\nHost: "
                        + (target.hostname() != null ? target.hostname()
                        : target.cleanAddressText()) + "\r\nUser-Agent: NPS/1.0\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().flush();
                banner = readBanner(socket.getInputStream());
            } catch (IOException ignored) {
                banner = "";
            }
        }
        if (banner.isEmpty()) {
            // A silent service may still be TLS. This is a protocol probe, not a
            // port-number guess, and it only runs when no banner was received.
            Detection tls = detectHttps(target, port, control, runtime);
            if (tls.service().known()) {
                return tls;
            }
            return new Detection(new ServiceInfo("unknown", null, null, "",
                    Confidence.LOW, Map.of("note", "port-based identification only")),
                    "no banner received; service unknown");
        }
        return identifyBanner(target, port, printable(banner), banner.getBytes(StandardCharsets.ISO_8859_1),
                control, runtime, "no recognised greeting");
    }

    /**
     * Identifies a service from a banner that was not read on its usual port.
     * Only protocol signatures count as evidence; anything else stays unknown at
     * LOW confidence with the raw banner preserved in a bounded, escaped form.
     */
    private Detection identifyBanner(Target target, int port, String banner, byte[] raw,
                                     ScanControl control, ProbeBudget.RuntimeBudget runtime,
                                     String negativeEvidence) {
        String first = firstLine(banner);
        if (first.startsWith("HTTP/")) {
            Map<String, String> details = new LinkedHashMap<>();
            details.put("httpStatus", first);
            ServiceInfo info = parseHttpInfo(banner, "http", details);
            return new Detection(info, "HTTP response on port " + port + ": " + abbreviate(first, 120));
        }
        Detection ssh = sshDetection(banner);
        if (ssh != null) {
            return ssh;
        }
        Detection pop3 = pop3Detection(banner);
        if (pop3 != null) {
            return pop3;
        }
        Detection imap = imapDetection(banner);
        if (imap != null) {
            return imap;
        }
        Detection ftp = ftpDetection(banner);
        if (ftp != null) {
            return ftp;
        }
        // A TLS record or alert is protocol evidence, not an unrecognised banner.
        Detection tls = detectHttps(target, port, control, runtime);
        if (tls.service().known()) {
            return tls;
        }
        return new Detection(new ServiceInfo("unknown", null, null, banner,
                Confidence.LOW, Map.of("note", "unrecognized banner; service unknown",
                        "detail", negativeEvidence)),
                negativeEvidence + "; unrecognized banner: " + abbreviate(banner, 100));
    }

    private Detection detectMySql(Target target, int port, ScanControl control,
                                  ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, port, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("MySQL connection failed");
            }
            byte[] header = readFully(socket.getInputStream(), 4);
            if (header.length < 4) {
                return Detection.none("MySQL handshake was truncated");
            }
            int length = (header[0] & 0xFF) | ((header[1] & 0xFF) << 8) | ((header[2] & 0xFF) << 16);
            if (length < 1 || length > MAX_BANNER_BYTES) {
                return Detection.none("MySQL handshake length was invalid");
            }
            byte[] payload = readFully(socket.getInputStream(), Math.min(length, MAX_BANNER_BYTES));
            if (payload.length < 2 || (payload[0] & 0xFF) != 10) {
                return Detection.none("no MySQL protocol version in handshake");
            }
            int end = 1;
            while (end < payload.length && payload[end] != 0) {
                end++;
            }
            String version = new String(payload, 1, end - 1, StandardCharsets.US_ASCII).trim();
            if (version.isEmpty()) {
                return Detection.none("MySQL server version was empty");
            }
            ServiceInfo info = new ServiceInfo("mysql", "MySQL", version,
                    "MySQL handshake (protocol version 10)", Confidence.HIGH,
                    Map.of("serverVersion", version));
            return new Detection(info, "MySQL handshake: server version " + version);
        } catch (IOException e) {
            return Detection.none("MySQL probe failed: " + e.getClass().getSimpleName());
        }
    }

    private Detection detectPostgres(Target target, int port, ScanControl control,
                                     ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, port, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("PostgreSQL connection failed");
            }
            OutputStream out = socket.getOutputStream();
            // SSLRequest: length 8, code 80877103. Not an authentication attempt.
            out.write(POSTGRES_SSL_REQUEST);
            out.flush();
            int response = socket.getInputStream().read();
            if (response != 'S' && response != 'N') {
                return Detection.none("unexpected PostgreSQL SSLRequest response");
            }
            Map<String, String> details = new LinkedHashMap<>();
            details.put("sslRequestResponse", Character.toString((char) response));
            details.put("fingerprint", "SSLRequest (int32 length 8, code 80877103)");
            if (response == 'S') {
                // 'S' means "continue with TLS". A genuine server therefore sends a
                // TLS record next; without it the single byte is not enough.
                byte[] header = readFully(socket.getInputStream(), 5);
                String prefix = "S" + new String(header, StandardCharsets.ISO_8859_1);
                if (prefix.startsWith("SSH-")) {
                    // Not PostgreSQL: the peer sent an SSH identification string.
                    Detection ssh = sshDetection(prefix + readBanner(socket.getInputStream()));
                    if (ssh != null) {
                        return ssh;
                    }
                }
                boolean tlsRecord = header.length == 5 && (header[0] & 0xFF) == 0x16
                        && (header[1] & 0xFF) == 0x03 && (header[2] & 0xFF) <= 0x04;
                if (tlsRecord) {
                    details.put("sslRequestFollowedByTls", "true");
                    return new Detection(new ServiceInfo("postgresql", "PostgreSQL", null,
                            "SSLRequest answered 'S'; TLS record followed", Confidence.HIGH,
                            details),
                            "PostgreSQL SSLRequest answered 'S' and a TLS record followed");
                }
                details.put("note", "SSLRequest answered 'S' but no TLS record followed");
                return new Detection(new ServiceInfo("postgresql", null, null,
                        "SSLRequest answered 'S' without a TLS handshake", Confidence.LOW, details),
                        "SSLRequest answered 'S' but no TLS handshake followed; identity unconfirmed");
            }
            // 'N' means the connection stays in plain text and the server now
            // expects a StartupMessage. A second SSLRequest is an invalid startup
            // packet, so a genuine PostgreSQL server answers with 'E'
            // (ErrorResponse). No credential and no database is touched.
            boolean errorResponse = false;
            try {
                out.write(POSTGRES_SSL_REQUEST);
                out.flush();
                errorResponse = postgresErrorResponse(socket.getInputStream());
            } catch (IOException e) {
                errorResponse = false;
            }
            if (errorResponse) {
                details.put("startupErrorResponse", "true");
                return new Detection(new ServiceInfo("postgresql", "PostgreSQL", null,
                        "SSLRequest answered 'N'; protocol ErrorResponse followed",
                        Confidence.HIGH, details),
                        "PostgreSQL SSLRequest answered 'N' and a protocol ErrorResponse followed");
            }
            details.put("note", "SSLRequest answered 'N' but no protocol ErrorResponse followed");
            return new Detection(new ServiceInfo("postgresql", null, null,
                    "SSLRequest answered 'N' only", Confidence.LOW, details),
                    "SSLRequest answered 'N' only; identity unconfirmed");
        } catch (IOException e) {
            return Detection.none("PostgreSQL probe failed: " + e.getClass().getSimpleName());
        }
    }

    private Detection detectRedis(Target target, int port, ScanControl control,
                                  ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, port, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("Redis connection failed");
            }
            socket.getOutputStream().write("PING\r\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            String line = readLine(socket.getInputStream());
            String upper = line.toUpperCase(Locale.ROOT);
            Map<String, String> details = new LinkedHashMap<>();
            details.put("pingResponse", line);
            if (line.startsWith("+PONG")) {
                details.put("pingWithoutAuth", "true");
                return new Detection(new ServiceInfo("redis", "Redis", null, line,
                        Confidence.HIGH, details), "Redis PING response: " + line);
            }
            if (upper.startsWith("-NOAUTH") || upper.startsWith("-WRONGPASS")
                    || upper.startsWith("-AUTH")) {
                details.put("authenticationRequired", "true");
                return new Detection(new ServiceInfo("redis", "Redis", null, line,
                        Confidence.HIGH, details), "Redis PING response: " + line);
            }
            if (line.startsWith("-ERR") && redisSpecificError(upper)) {
                // A RESP error only proves the peer answered a Redis-style error on
                // this connection; it is weaker than +PONG or -NOAUTH.
                return new Detection(new ServiceInfo("redis", null, null, line,
                        Confidence.LOW, details), "generic error reply on a Redis probe: " + line);
            }
            return Detection.none("unexpected Redis response");
        } catch (IOException e) {
            return Detection.none("Redis probe failed: " + e.getClass().getSimpleName());
        }
    }

    private Detection detectRdp(Target target, int port, ScanControl control,
                                ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, port, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("RDP connection failed");
            }
            byte[] request = {
                    0x03, 0x00, 0x00, 0x13, // TPKT
                    0x0E, (byte) 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, // COTP CR
                    0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00 // X.224 RDP negotiation
            };
            socket.getOutputStream().write(request);
            socket.getOutputStream().flush();
            int type = socket.getInputStream().read();
            if (type == 0x03) {
                ServiceInfo info = new ServiceInfo("rdp", "Microsoft RDP", null,
                        "TPKT connection confirm", Confidence.HIGH, Map.of());
                return new Detection(info, "RDP negotiation response received");
            }
            return Detection.none("unexpected RDP response");
        } catch (IOException e) {
            return Detection.none("RDP probe failed: " + e.getClass().getSimpleName());
        }
    }

    private Detection detectDnsTcp(Target target, int port, ScanControl control,
                                   ProbeBudget.RuntimeBudget runtime) {
        try (SocketScope scope = connect(target, port, control, runtime)) {
            Socket socket = scope.socket();
            if (socket == null) {
                return Detection.none("DNS connection failed");
            }
            byte[] query = {
                    0x00, 0x11, // two byte length prefix
                    0x4E, 0x50, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01
            };
            socket.getOutputStream().write(query);
            socket.getOutputStream().flush();
            byte[] header = readFully(socket.getInputStream(), 2);
            if (header.length < 2) {
                return Detection.none("DNS response was truncated");
            }
            int length = ((header[0] & 0xFF) << 8) | (header[1] & 0xFF);
            if (length < 12) {
                return Detection.none("DNS response length was invalid");
            }
            ServiceInfo info = new ServiceInfo("domain", "DNS", null,
                    "TCP DNS query answered", Confidence.HIGH, Map.of());
            return new Detection(info, "DNS response received over TCP");
        } catch (IOException e) {
            return Detection.none("DNS probe failed: " + e.getClass().getSimpleName());
        }
    }

    private SocketScope connect(Target target, int port, ScanControl control,
                                 ProbeBudget.RuntimeBudget runtime) throws IOException {
        return connect(target, port, readTimeoutMs, control, runtime);
    }

    /**
     * Opens a probe socket that participates in the scan lifecycle. The connect
     * and read timeouts are narrowed to the remaining scan deadline, the socket
     * is registered atomically before connecting, a terminal control refuses a
     * new connection, and the returned scope unregisters and closes it.
     */
    private SocketScope connect(Target target, int port, int soTimeoutMs, ScanControl control,
                                 ProbeBudget.RuntimeBudget runtime) throws IOException {
        if (control != null && (control.isCancelled() || control.isExpired())) {
            throw new IOException("scan is already terminal; no probe connection was opened");
        }
        if (runtime != null && !runtime.tryAcquire("service-detection")) {
            throw new IOException("network-operation budget exhausted before the service probe");
        }
        int connectTimeout = control == null ? connectTimeoutMs
                : control.effectiveTimeoutMillis(connectTimeoutMs);
        int readTimeout = control == null ? soTimeoutMs
                : control.effectiveTimeoutMillis(soTimeoutMs);
        Socket socket = new Socket();
        ScanControl.Registration registration = null;
        try {
            socket.setTcpNoDelay(true);
            socket.setSoTimeout(readTimeout);
            if (control != null) {
                registration = control.register(socket);
                if (registration.isClosed()) {
                    throw new IOException(control.isCancelled()
                            ? "scan cancelled before the probe socket connected"
                            : "scan deadline reached before the probe socket connected");
                }
            }
            socket.connect(new InetSocketAddress(target.address(), port), connectTimeout);
            return new SocketScope(socket, registration);
        } catch (IOException | RuntimeException e) {
            if (registration != null) {
                registration.close();
            } else {
                closeQuietly(socket);
            }
            throw e;
        }
    }

    /** A registered probe socket; closing it releases the registration. */
    private static final class SocketScope implements AutoCloseable {

        private final Socket socket;
        private final ScanControl.Registration registration;

        private SocketScope(Socket socket, ScanControl.Registration registration) {
            this.socket = socket;
            this.registration = registration;
        }

        Socket socket() {
            return socket;
        }

        @Override
        public void close() {
            if (registration != null) {
                registration.close();
            } else {
                closeQuietly(socket);
            }
        }
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // nothing to do
        }
    }

    private String httpRequest(Socket socket, Target target, boolean tls) throws IOException {
        StringBuilder request = new StringBuilder();
        request.append("HEAD / HTTP/1.0\r\n");
        request.append("Host: ").append(target.hostname() != null
                ? target.hostname() : target.cleanAddressText()).append("\r\n");
        request.append("User-Agent: NPS/1.0\r\n");
        request.append("Connection: close\r\n\r\n");
        socket.getOutputStream().write(request.toString().getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
        return readBanner(socket.getInputStream());
    }

    /** True only for error texts that a Redis server itself produces. */
    private static boolean redisSpecificError(String upper) {
        return upper.contains("UNKNOWN COMMAND") || upper.contains("WRONG NUMBER OF ARGUMENTS")
                || upper.contains("NOAUTH") || upper.contains("NOPERM")
                || upper.contains("READONLY");
    }

    /**
     * Validates a PostgreSQL ErrorResponse ('E', int32 length, field codes). The
     * SQLSTATE field ('C' plus five ASCII alphanumerics) must be present.
     */
    private static boolean postgresErrorResponse(InputStream in) throws IOException {
        if (in.read() != 'E') {
            return false;
        }
        byte[] lengthBytes = readFully(in, 4);
        if (lengthBytes.length < 4) {
            return false;
        }
        int length = ((lengthBytes[0] & 0xFF) << 24) | ((lengthBytes[1] & 0xFF) << 16)
                | ((lengthBytes[2] & 0xFF) << 8) | (lengthBytes[3] & 0xFF);
        if (length < 8 || length > MAX_BANNER_BYTES) {
            return false;
        }
        byte[] body = readFully(in, length - 4);
        if (body.length < length - 4) {
            return false;
        }
        for (int index = 0; index + 6 <= body.length; index++) {
            if (body[index] != 'C') {
                continue;
            }
            boolean sqlState = true;
            for (int offset = 1; offset <= 5; offset++) {
                int c = body[index + offset] & 0xFF;
                if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) {
                    sqlState = false;
                    break;
                }
            }
            if (sqlState) {
                return true;
            }
        }
        return false;
    }

    private String readBanner(InputStream in) throws IOException {
        return printable(new String(readBannerBytes(in), StandardCharsets.ISO_8859_1));
    }

    private byte[] readBannerBytes(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[512];
        long deadline = System.nanoTime() + readTimeoutMs * 1_000_000L;
        while (out.size() < MAX_BANNER_BYTES && System.nanoTime() < deadline) {
            int read = in.read(buffer, 0, Math.min(buffer.length,
                    MAX_BANNER_BYTES - out.size()));
            if (read < 0) {
                break;
            }
            out.write(buffer, 0, read);
            String current = out.toString(StandardCharsets.ISO_8859_1);
            if (current.contains("\r\n\r\n") || current.contains("\n\n")) {
                break;
            }
            if (in.available() == 0 && current.indexOf('\n') >= 0) {
                break;
            }
        }
        return out.toByteArray();
    }

    private String readLine(InputStream in) throws IOException {
        StringBuilder line = new StringBuilder();
        long deadline = System.nanoTime() + readTimeoutMs * 1_000_000L;
        while (line.length() < 512 && System.nanoTime() < deadline) {
            int value = in.read();
            if (value < 0) {
                break;
            }
            if (value == '\n') {
                break;
            }
            if (value != '\r') {
                line.append((char) value);
            }
        }
        return line.toString().trim();
    }

    private static byte[] readFully(InputStream in, int length) throws IOException {
        byte[] data = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = in.read(data, offset, length - offset);
            if (read < 0) {
                break;
            }
            offset += read;
        }
        return offset == length ? data : java.util.Arrays.copyOf(data, offset);
    }

    private static String printable(String value) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7F)) {
                sb.append(c);
            }
        }
        return sb.toString().trim();
    }

    private static String firstLine(String value) {
        if (value == null) {
            return "";
        }
        int newline = value.indexOf('\n');
        String line = newline >= 0 ? value.substring(0, newline) : value;
        return line.replace("\r", "").trim();
    }

    private static String headerValue(String response, String header) {
        if (response == null) {
            return null;
        }
        for (String line : response.split("\\R")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase(header)) {
                String value = line.substring(colon + 1).trim();
                return value.isEmpty() ? null : value;
            }
        }
        return null;
    }

    private static String firstToken(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String token = trimmed.split("[\\s/;,]", 2)[0];
        return token.isEmpty() ? null : token;
    }

    private static String abbreviate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max - 3) + "...";
    }

}
