package com.nps.scanner.raw;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The capability report must stay accurate: this backend is IPv4/Ethernet only,
 * and neither raw IPv6 nor raw loopback is implemented. A capture handle being
 * openable is not a live scan and the summary must say so.
 */
class RawBackendStatusTest {

    @Test
    void availableStatusDocumentsIpv4OnlyAndTheVerificationBoundary() {
        RawBackendStatus status = RawBackendStatus.available(
                "libpcap 1.10.4", "en0", "capture privileges verified on en0", List.of("en0"));
        assertTrue(status.available());
        assertEquals(RawBackendStatus.Kind.AVAILABLE, status.kind());
        assertFalse(status.ipv6Supported(), "raw IPv6 is not implemented by this backend");
        assertFalse(status.loopbackSupported(), "raw loopback is not implemented by this backend");
        String summary = status.summary();
        assertTrue(summary.contains("IPv4"), summary);
        assertTrue(summary.contains("IPv6"), summary);
        assertTrue(summary.contains("loopback"), summary);
        assertTrue(summary.contains("live scan not verified"), summary);
        assertEquals("", status.prerequisite());
    }

    @Test
    void unavailableStatusesKeepTheirClassAndNeverClaimUnsupportedFamilies() {
        for (RawBackendStatus.Kind kind : new RawBackendStatus.Kind[]{
                RawBackendStatus.Kind.NATIVE_LIBRARY_MISSING,
                RawBackendStatus.Kind.INTERFACE_UNAVAILABLE,
                RawBackendStatus.Kind.UNSUPPORTED_LINK_TYPE,
                RawBackendStatus.Kind.INSUFFICIENT_PRIVILEGES}) {
            RawBackendStatus status = RawBackendStatus.unavailable(kind, "detail text",
                    "prerequisite text", List.of());
            assertFalse(status.available());
            assertEquals(kind, status.kind());
            assertTrue(status.summary().contains(kind.label()), status.summary());
            assertFalse(status.ipv6Supported());
            assertFalse(status.loopbackSupported());
            assertEquals("prerequisite text", status.prerequisite());
        }
    }
}
