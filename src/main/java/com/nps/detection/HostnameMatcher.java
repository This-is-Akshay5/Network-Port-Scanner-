package com.nps.detection;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import java.net.InetAddress;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Certificate hostname verification against the subject alternative names.
 *
 * <p>DNS names support a single wildcard label ({@code *.example.com}). If the
 * certificate has no SAN entries at all, the subject CN is used, which is the
 * legacy behaviour still expected by some private CAs.
 */
public final class HostnameMatcher {

    private static final int SAN_DNS = 2;
    private static final int SAN_IP = 7;

    private HostnameMatcher() {
    }

    public static boolean matches(String host, X509Certificate certificate) {
        if (host == null || host.isBlank() || certificate == null) {
            return false;
        }
        String expected = host.trim();
        if (expected.startsWith("[") && expected.endsWith("]")) {
            expected = expected.substring(1, expected.length() - 1);
        }
        List<String> dnsNames = new ArrayList<>();
        List<String> ipNames = new ArrayList<>();
        collectNames(certificate, dnsNames, ipNames);

        if (looksLikeIp(expected)) {
            if (!ipNames.isEmpty()) {
                for (String candidate : ipNames) {
                    if (sameAddress(expected, candidate)) {
                        return true;
                    }
                }
                return false;
            }
            // No IP SANs: a certificate cannot legitimately assert an IP through CN.
            return false;
        }
        if (!dnsNames.isEmpty()) {
            // A certificate with SANs is validated only against the SANs.
            for (String candidate : dnsNames) {
                if (matchesPattern(expected, candidate)) {
                    return true;
                }
            }
            return false;
        }
        String commonName = commonName(certificate);
        return commonName != null && matchesPattern(expected, commonName);
    }

    /**
     * True when the certificate asserts at least one IP address SAN. Used to
     * decide whether an IP literal comparison is meaningful at all.
     */
    public static boolean hasIpAddressName(X509Certificate certificate) {
        List<String> dnsNames = new ArrayList<>();
        List<String> ipNames = new ArrayList<>();
        collectNames(certificate, dnsNames, ipNames);
        return !ipNames.isEmpty();
    }

    static void collectNames(X509Certificate certificate, List<String> dnsNames,
                             List<String> ipNames) {
        Collection<List<?>> names;
        try {
            names = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            return;
        }
        if (names == null) {
            return;
        }
        for (List<?> entry : names) {
            if (entry == null || entry.size() < 2 || !(entry.get(0) instanceof Integer type)) {
                continue;
            }
            Object value = entry.get(1);
            if (!(value instanceof String text)) {
                continue;
            }
            if (type == SAN_DNS) {
                dnsNames.add(text);
            } else if (type == SAN_IP) {
                ipNames.add(text);
            }
        }
    }

    static String commonName(X509Certificate certificate) {
        try {
            LdapName name = new LdapName(certificate.getSubjectX500Principal().getName());
            for (Rdn rdn : name.getRdns()) {
                if ("CN".equalsIgnoreCase(rdn.getType())) {
                    Object value = rdn.getValue();
                    return value == null ? null : value.toString();
                }
            }
        } catch (InvalidNameException e) {
            return null;
        }
        return null;
    }

    /** Wildcard-aware, case-insensitive DNS name match. */
    public static boolean matchesPattern(String host, String pattern) {
        if (host == null || pattern == null) {
            return false;
        }
        String normalizedHost = trimDot(host.trim().toLowerCase(Locale.ROOT));
        String normalizedPattern = trimDot(pattern.trim().toLowerCase(Locale.ROOT));
        if (normalizedHost.isEmpty() || normalizedPattern.isEmpty()) {
            return false;
        }
        if (!normalizedPattern.startsWith("*.")) {
            return normalizedHost.equals(normalizedPattern);
        }
        String suffix = normalizedPattern.substring(1); // ".example.com"
        if (!normalizedHost.endsWith(suffix)) {
            return false;
        }
        String label = normalizedHost.substring(0, normalizedHost.length() - suffix.length());
        return !label.isEmpty() && label.indexOf('.') < 0;
    }

    static boolean looksLikeIp(String value) {
        if (value.indexOf(':') >= 0) {
            return true;
        }
        return value.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }

    private static boolean sameAddress(String left, String right) {
        try {
            return InetAddress.getByName(left).equals(InetAddress.getByName(right));
        } catch (Exception e) {
            return left.equalsIgnoreCase(right);
        }
    }

    private static String trimDot(String value) {
        return value.endsWith(".") ? value.substring(0, value.length() - 1) : value;
    }
}
