package com.nps.detection;

import com.nps.scanner.ProbeBudget;
import com.nps.scanner.ScanControl;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * TLS and certificate inspection for service detection.
 *
 * <p>The inspection connection deliberately bypasses default trust validation so
 * that expired, self-signed and mismatched certificates can still be examined.
 * That bypass is confined to this probe:
 * <ul>
 *   <li>{@code certChainTrusted} comes from a separate PKIX validation of the
 *       presented chain against the JVM's default trust store, not from the
 *       inspection handshake.</li>
 *   <li>{@code certHostnameMatch} comes from matching the presented certificate
 *       against the scanned host, not from the handshake.</li>
 *   <li>{@code certSelfSigned} requires the certificate signature to verify with
 *       its own public key; equal subject and issuer alone is not sufficient.</li>
 * </ul>
 *
 * <p>Legacy protocol probing never changes JVM-wide security settings. JDK 21
 * disables TLS 1.0/1.1 for clients by default, so a failed probe is recorded as
 * {@code blocked-by-jvm-policy} rather than reported as "not supported".
 */
public final class TlsInspector {

    public static final String INSPECTION_NOTE =
            "certificate inspection connection bypasses default trust validation; "
                    + "trust and hostname fields are computed separately";

    private static final int MAX_RESPONSE_BYTES = 4096;

    private TlsInspector() {
    }

    public record Result(Map<String, String> details, String httpResponse, String evidence) {
    }

    public static Result inspect(InetSocketAddress address, String host, boolean ipLiteral,
                                 int connectTimeoutMs, int readTimeoutMs, byte[] request)
            throws IOException {
        return inspect(address, host, ipLiteral, connectTimeoutMs, readTimeoutMs, request,
                null, null);
    }

    /**
     * Deadline-aware TLS inspection. The primary handshake, the HTTP request and
     * both legacy TLS attempts are registered with the scan control, bounded by
     * the remaining deadline, and abandoned when the scan becomes terminal.
     */
    public static Result inspect(InetSocketAddress address, String host, boolean ipLiteral,
                                 int connectTimeoutMs, int readTimeoutMs, byte[] request,
                                 ScanControl control, ProbeBudget.RuntimeBudget runtime)
            throws IOException {
        if (terminal(control)) {
            throw new IOException("scan is already terminal; no TLS inspection was started");
        }
        if (runtime != null && !runtime.tryAcquire("tls-inspection")) {
            throw new IOException("network-operation budget exhausted before TLS inspection");
        }
        int connectTimeout = control == null ? connectTimeoutMs
                : control.effectiveTimeoutMillis(connectTimeoutMs);
        int readTimeout = control == null ? readTimeoutMs
                : control.effectiveTimeoutMillis(readTimeoutMs);
        SSLSocket socket = null;
        ScanControl.Registration registration = null;
        try {
            SSLContext context = permissiveContext();
            socket = (SSLSocket) context.getSocketFactory().createSocket();
            socket.setSoTimeout(Math.max(50, readTimeout));
            configurePeer(socket, host, ipLiteral);
            if (control != null) {
                registration = control.register(socket);
                if (registration.isClosed()) {
                    throw new IOException(terminal(control)
                            ? "scan is terminal; no TLS handshake was started" : "");
                }
            }
            socket.connect(address, connectTimeout);
            socket.startHandshake();

            Map<String, String> details = new LinkedHashMap<>();
            details.put("tlsVersion", socket.getSession().getProtocol());
            details.put("tlsCipher", socket.getSession().getCipherSuite());
            details.put("tlsInspectionNote", INSPECTION_NOTE);

            String subject = "unknown";
            String issuer = "unknown";
            String notAfter = "";
            java.security.cert.Certificate[] peerChain = socket.getSession().getPeerCertificates();
            X509Certificate[] chain = Arrays.stream(peerChain)
                    .filter(X509Certificate.class::isInstance)
                    .map(X509Certificate.class::cast)
                    .toArray(X509Certificate[]::new);
            if (chain.length > 0) {
                X509Certificate leaf = chain[0];
                subject = leaf.getSubjectX500Principal().getName();
                issuer = leaf.getIssuerX500Principal().getName();
                notAfter = leaf.getNotAfter().toInstant().toString();
                details.put("certSubject", subject);
                details.put("certIssuer", issuer);
                details.put("certNotBefore", leaf.getNotBefore().toInstant().toString());
                details.put("certNotAfter", notAfter);
                boolean expired = leaf.getNotAfter().toInstant().isBefore(Instant.now());
                boolean notYetValid = leaf.getNotBefore().toInstant().isAfter(Instant.now());
                details.put("certExpired", Boolean.toString(expired));
                details.put("certNotYetValid", Boolean.toString(notYetValid));
                details.put("certValidityDays", Long.toString(
                        ChronoUnit.DAYS.between(leaf.getNotBefore().toInstant(),
                                leaf.getNotAfter().toInstant())));
                String sanPresent = "unknown";
                try {
                    java.util.Collection<java.util.List<?>> san = leaf.getSubjectAlternativeNames();
                    sanPresent = san == null || san.isEmpty() ? "false" : "true";
                } catch (java.security.cert.CertificateParsingException e) {
                    // A malformed SAN extension is reported as unknown, never guessed.
                    sanPresent = "unknown";
                }
                details.put("certSanPresent", sanPresent);
                details.put("certRevocationChecked", "false");
                details.put("certSelfSigned", selfSignedStatus(leaf));
                details.put("certChainTrusted", chainTrusted(chain));
                details.put("certServerAuthEku", serverAuthEku(leaf));
                // An IP literal can only match through an IP address SAN. Without
                // one, the comparison is not meaningful and stays unknown rather
                // than producing a hostname-mismatch finding for every IP scan.
                if (host == null || host.isBlank()
                        || (ipLiteral && !HostnameMatcher.hasIpAddressName(leaf))) {
                    details.put("certHostnameMatch", "unknown");
                } else {
                    details.put("certHostnameMatch",
                            Boolean.toString(HostnameMatcher.matches(host, leaf)));
                }
            } else {
                details.put("certChainTrusted", "unknown");
                details.put("certHostnameMatch", "unknown");
            }

            LegacyProbe legacy = probeLegacyProtocols(address, host, ipLiteral, connectTimeoutMs,
                    control, runtime);
            details.put("tlsDeprecatedProtocols",
                    legacy.accepted().isEmpty() ? legacy.note() : String.join(",", legacy.accepted()));

            String response = "";
            if (request != null && request.length > 0 && !terminal(control)) {
                socket.getOutputStream().write(request);
                socket.getOutputStream().flush();
                response = readResponse(socket.getInputStream(), readTimeout,
                        control);
            }
            String evidence = "TLS " + details.get("tlsVersion") + " handshake with cipher "
                    + details.get("tlsCipher") + "; certificate subject " + subject
                    + "; expires " + notAfter + "; self-signed="
                    + details.getOrDefault("certSelfSigned", "unknown")
                    + ", chainTrusted=" + details.getOrDefault("certChainTrusted", "unknown")
                    + ", hostnameMatch=" + details.getOrDefault("certHostnameMatch", "unknown");
            return new Result(details, response, evidence);
        } finally {
            if (registration != null) {
                registration.close();
            } else if (socket != null) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // Best effort close of an inspection socket.
                }
            }
        }
    }

    private static boolean terminal(ScanControl control) {
        return control != null && (control.isCancelled() || control.isExpired());
    }

    private record LegacyProbe(List<String> accepted, String note) {
    }

    private static LegacyProbe probeLegacyProtocols(InetSocketAddress address, String host,
                                                    boolean ipLiteral, int connectTimeoutMs,
                                                    ScanControl control,
                                                    ProbeBudget.RuntimeBudget runtime) {
        List<String> accepted = new ArrayList<>();
        String note = "none";
        // When the JVM policy blocks one legacy protocol it blocks every older
        // one with the same constraint, so the second attempt is skipped instead
        // of opening another doomed connection.
        boolean blockedByPolicy = false;
        for (String protocol : List.of("TLSv1.1", "TLSv1")) {
            if (terminal(control)) {
                note = accepted.isEmpty() ? "cancelled-or-expired" : note;
                break;
            }
            if (runtime != null && !runtime.tryAcquire("tls-legacy")) {
                note = accepted.isEmpty() ? "network-budget-exhausted" : note;
                break;
            }
            int connectTimeout = control == null ? connectTimeoutMs
                    : control.effectiveTimeoutMillis(connectTimeoutMs);
            SSLSocket socket = null;
            ScanControl.Registration registration = null;
            try {
                socket = (SSLSocket) permissiveContext().getSocketFactory().createSocket();
                socket.setSoTimeout(Math.max(200, connectTimeout));
                socket.setEnabledProtocols(new String[]{protocol});
                configurePeer(socket, host, ipLiteral);
                if (control != null) {
                    registration = control.register(socket);
                    if (registration.isClosed()) {
                        note = "cancelled-or-expired";
                        break;
                    }
                }
                socket.connect(address, connectTimeout);
                socket.startHandshake();
                accepted.add(protocol);
            } catch (IllegalArgumentException e) {
                note = "blocked-by-jvm-policy";
                blockedByPolicy = true;
            } catch (IOException e) {
                String message = String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT);
                if (message.contains("protocol is disabled") || message.contains("no appropriate protocol")
                        || message.contains("algorithm constraints")) {
                    note = "blocked-by-jvm-policy";
                    blockedByPolicy = true;
                } else if (accepted.isEmpty()) {
                    note = "refused-or-unavailable";
                }
            } finally {
                if (registration != null) {
                    registration.close();
                } else if (socket != null) {
                    try {
                        socket.close();
                    } catch (IOException ignored) {
                        // best effort
                    }
                }
            }
            if (blockedByPolicy) {
                // The same JVM policy disables every older protocol.
                break;
            }
        }
        return new LegacyProbe(accepted, note);
    }

    private static void configurePeer(SSLSocket socket, String host, boolean ipLiteral) {
        SSLParameters parameters = socket.getSSLParameters();
        if (!ipLiteral && host != null && !host.isBlank()) {
            try {
                parameters.setServerNames(List.of(new SNIHostName(host)));
            } catch (IllegalArgumentException ignored) {
                // An invalid SNI name must not prevent certificate inspection.
            }
        }
        socket.setSSLParameters(parameters);
    }

    private static String selfSignedStatus(X509Certificate certificate) {
        boolean samePrincipal = certificate.getSubjectX500Principal()
                .equals(certificate.getIssuerX500Principal());
        if (!samePrincipal) {
            return "false";
        }
        try {
            certificate.verify(certificate.getPublicKey());
            return "true";
        } catch (Exception e) {
            // Equal names but the signature does not verify with the same key: the
            // certificate may be issued by a CA that reuses the subject name.
            return "unknown";
        }
    }

    /**
     * Extended key usage: a certificate that explicitly declares its usages must
     * include serverAuth (1.3.6.1.5.5.7.3.1). An absent extension is reported as
     * unknown, not as a failure.
     */
    private static String serverAuthEku(X509Certificate certificate) {
        try {
            List<String> usages = certificate.getExtendedKeyUsage();
            if (usages == null || usages.isEmpty()) {
                return "unknown";
            }
            return Boolean.toString(usages.contains("1.3.6.1.5.5.7.3.1")
                    || usages.contains("2.5.29.37.0"));
        } catch (java.security.cert.CertificateParsingException e) {
            return "unknown";
        }
    }

    private static String chainTrusted(X509Certificate[] chain) {
        try {
            TrustManagerFactory factory = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            factory.init((KeyStore) null);
            X509TrustManager trustManager = null;
            for (TrustManager manager : factory.getTrustManagers()) {
                if (manager instanceof X509TrustManager x509) {
                    trustManager = x509;
                    break;
                }
            }
            if (trustManager == null || trustManager.getAcceptedIssuers().length == 0) {
                return "unknown";
            }
            Set<TrustAnchor> anchors = new java.util.HashSet<>();
            for (X509Certificate ca : trustManager.getAcceptedIssuers()) {
                anchors.add(new TrustAnchor(ca, null));
            }
            PKIXParameters parameters = new PKIXParameters(anchors);
            parameters.setRevocationEnabled(false);
            CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
            CertPathValidator.getInstance("PKIX").validate(
                    certificateFactory.generateCertPath(Arrays.asList(chain)), parameters);
            return "true";
        } catch (Exception e) {
            return "false";
        }
    }

    private static SSLContext permissiveContext() {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[]{new AcceptingTrustManager()}, new SecureRandom());
            return context;
        } catch (Exception e) {
            throw new IllegalStateException("cannot create TLS inspection context", e);
        }
    }

    private static String readResponse(InputStream in, int readTimeoutMs, ScanControl control)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[512];
        long deadline = System.nanoTime() + readTimeoutMs * 1_000_000L;
        while (out.size() < MAX_RESPONSE_BYTES && System.nanoTime() < deadline
                && !terminal(control)) {
            int read = in.read(buffer, 0, Math.min(buffer.length, MAX_RESPONSE_BYTES - out.size()));
            if (read < 0) {
                break;
            }
            out.write(buffer, 0, read);
            String current = out.toString(java.nio.charset.StandardCharsets.ISO_8859_1);
            if (current.contains("\r\n\r\n") || current.contains("\n\n")) {
                break;
            }
            if (in.available() == 0 && current.indexOf('\n') >= 0) {
                break;
            }
        }
        return out.toString(java.nio.charset.StandardCharsets.ISO_8859_1);
    }

    /**
     * Accepts any certificate. Used only by the inspection connection described in
     * the class documentation; it is never used for ordinary application traffic.
     */
    private static final class AcceptingTrustManager implements X509TrustManager {

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
            throw new UnsupportedOperationException("certificate inspection only");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
            // Deliberately permissive: this connection inspects, it does not authenticate.
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
