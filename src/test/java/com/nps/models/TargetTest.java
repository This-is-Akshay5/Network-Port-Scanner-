package com.nps.models;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

class TargetTest {

    private static InetAddress address(String text) {
        try {
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void reverseNameNeverReplacesTheOriginalHostname() {
        Target target = Target.of("example.test", address("192.0.2.60"))
                .withReverseName("ptr.example.test");
        assertEquals("example.test", target.hostname());
        assertEquals("example.test", target.original());
        assertEquals("ptr.example.test", target.reverseText());
        assertEquals("example.test (192.0.2.60)", target.displayHost());
    }

    @Test
    void aMissingReverseNameStaysEmpty() {
        Target target = Target.of(address("192.0.2.61"));
        assertEquals("", target.reverseText());
        assertNull(target.reverseName());
        assertEquals("", target.withReverseName("  ").reverseText());
    }

    @Test
    void scopeIdsAreStrippedFromReportedAddresses() throws Exception {
        java.net.NetworkInterface loopback = java.net.NetworkInterface.getByInetAddress(
                address("127.0.0.1"));
        if (loopback == null) {
            return; // no interface to attach a scope id to
        }
        byte[] raw = address("fe80::1").getAddress();
        Target target = new Target("fe80::1", null,
                java.net.Inet6Address.getByAddress(null, raw, loopback.getIndex()));
        String text = target.cleanAddressText();
        assertFalse(text.contains("%"), text);
        String full = target.addressText();
        int scope = full.indexOf('%');
        assertEquals(scope < 0 ? full : full.substring(0, scope), text);
    }

    @Test
    void requestedTechniqueIsKeptSeparateFromTheFallback() {
        ScanOptions options = ScanOptions.builder().technique(ScanTechnique.TCP_CONNECT).build();
        ScanRequest request = new ScanRequest(java.util.List.of(Target.of(address("192.0.2.62"))),
                java.util.List.of(22), options, "192.0.2.62", "22", ScanTechnique.TCP_SYN);
        assertEquals(ScanTechnique.TCP_SYN, request.requestedTechnique());
        assertEquals(ScanTechnique.TCP_CONNECT, request.technique());
        assertEquals(true, request.fallbackApplied());
        ScanRequest direct = new ScanRequest(java.util.List.of(Target.of(address("192.0.2.63"))),
                java.util.List.of(22), options, "192.0.2.63", "22");
        assertEquals(false, direct.fallbackApplied());
    }
}
