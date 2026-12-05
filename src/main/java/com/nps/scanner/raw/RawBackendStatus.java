package com.nps.scanner.raw;

import java.util.List;

/**
 * Result of probing the native packet backend.
 *
 * <p>The outcome is classified instead of reduced to a single boolean, so the
 * doctor and the CLI can tell a missing native library from an unavailable
 * interface, an unsupported link type and insufficient privileges. A successful
 * probe only proves that a capture handle can be opened; a complete live raw scan
 * is verified separately (see docs/RAW_VERIFICATION.md).
 */
public record RawBackendStatus(Kind kind, String libpcapVersion, String interfaceName,
                               String detail, String prerequisite, List<String> interfaces,
                               boolean ipv6Supported) {

    /** Distinguishable raw backend outcomes. */
    public enum Kind {
        AVAILABLE("available"),
        NATIVE_LIBRARY_MISSING("native library missing"),
        INTERFACE_UNAVAILABLE("interface unavailable"),
        UNSUPPORTED_LINK_TYPE("unsupported link type"),
        INSUFFICIENT_PRIVILEGES("insufficient privileges");

        private final String label;

        Kind(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    public RawBackendStatus {
        detail = detail == null ? "" : detail;
        prerequisite = prerequisite == null ? "" : prerequisite;
        interfaces = interfaces == null ? List.of() : List.copyOf(interfaces);
    }

    public boolean available() {
        return kind == Kind.AVAILABLE;
    }

    public static RawBackendStatus unavailable(Kind kind, String detail, String prerequisite,
                                               List<String> interfaces) {
        return new RawBackendStatus(kind, null, null, detail, prerequisite, interfaces, false);
    }

    public static RawBackendStatus available(String version, String iface, String detail,
                                            List<String> interfaces) {
        return new RawBackendStatus(Kind.AVAILABLE, version, iface, detail, "", interfaces,
                false);
    }

    public String summary() {
        if (available()) {
            return "available (libpcap " + libpcapVersion + ", interface " + interfaceName
                    + "; IPv4 only; capture handle opened, live scan not verified here)";
        }
        return kind.label() + ": " + detail;
    }
}