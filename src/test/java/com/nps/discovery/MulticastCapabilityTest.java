package com.nps.discovery;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The doctor's multicast capability report must match the runtime facts. */
class MulticastCapabilityTest {

    private static MulticastCapability.Nic nic(String name, boolean up, boolean multicast,
                                               boolean loopback, boolean ipv4, boolean ipv6) {
        return new MulticastCapability.Nic(name, up, multicast, loopback, ipv4, ipv6);
    }

    @Test
    void usableMulticastInterfaceIsReportedAvailableWithItsFamilies() {
        MulticastCapability.Result result = MulticastCapability.classify(List.of(
                nic("en0", true, true, false, true, true)));
        assertTrue(result.available());
        assertEquals(List.of("en0 (IPv4+IPv6)"), result.interfaces());
        assertTrue(result.detail().contains("en0"), result.detail());
    }

    @Test
    void ipv4OnlyInterfaceIsStillAvailable() {
        MulticastCapability.Result result = MulticastCapability.classify(List.of(
                nic("eth0", true, true, false, true, false)));
        assertTrue(result.available());
        assertEquals(List.of("eth0 (IPv4)"), result.interfaces());
    }

    @Test
    void loopbackInterfacesNeverCountAsMulticastDiscoveryInterfaces() {
        MulticastCapability.Result result = MulticastCapability.classify(List.of(
                nic("lo0", true, true, true, true, true)));
        assertFalse(result.available());
        assertTrue(result.detail().contains("non-loopback"), result.detail());
    }

    @Test
    void downInterfacesAreNotUsable() {
        MulticastCapability.Result result = MulticastCapability.classify(List.of(
                nic("en0", false, true, false, true, false)));
        assertFalse(result.available());
        assertTrue(result.detail().contains("up, non-loopback") || result.detail().contains("up"),
                result.detail());
    }

    @Test
    void interfacesWithoutMulticastSupportAreReportedWithThatReason() {
        MulticastCapability.Result result = MulticastCapability.classify(List.of(
                nic("en0", true, false, false, true, false)));
        assertFalse(result.available());
        assertTrue(result.detail().contains("multicast support"), result.detail());
    }

    @Test
    void interfaceWithoutAnAddressIsNotUsable() {
        MulticastCapability.Result result = MulticastCapability.classify(List.of(
                nic("en0", true, true, false, false, false)));
        assertFalse(result.available());
        assertTrue(result.detail().contains("IP address"), result.detail());
    }

    @Test
    void noInterfacesAtAllIsReportedAsUnavailable() {
        MulticastCapability.Result result = MulticastCapability.classify(List.of());
        assertFalse(result.available());
        assertEquals("no network interfaces were found", result.detail());
    }

    @Test
    void everyUsableInterfaceIsListedSoSelectionIsExplicit() {
        MulticastCapability.Result result = MulticastCapability.classify(List.of(
                nic("lo0", true, true, true, true, false),
                nic("en0", true, true, false, true, true),
                nic("veth-probe", true, true, false, true, false),
                nic("en1", false, true, false, true, false)));
        assertTrue(result.available());
        assertEquals(List.of("en0 (IPv4+IPv6)", "veth-probe (IPv4)"), result.interfaces());
    }
}
