package com.nps;

import com.nps.models.AddressFamily;
import com.nps.models.IpPreference;
import com.nps.models.Target;
import com.nps.network.Cidr;
import com.nps.network.DnsResolver;
import com.nps.network.TargetParser;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Scoped IPv6 parsing and bounded target expansion. */
class ScopedIpv6TargetTest {

    private static DnsResolver resolver;
    private static TargetParser parser;

    @BeforeAll
    static void setUp() {
        resolver = new DnsResolver(2000);
        parser = new TargetParser(resolver);
    }

    @AfterAll
    static void tearDown() {
        resolver.close();
    }

    private static NetworkInterface loopbackInterface() throws Exception {
        return NetworkInterface.getByInetAddress(InetAddress.getLoopbackAddress());
    }

    @Test
    void preservesTheScopeIdentifierOfALinkLocalTarget() throws Exception {
        NetworkInterface loopback = loopbackInterface();
        Assumptions.assumeTrue(loopback != null, "no loopback interface available");
        String spec = "fe80::1%" + loopback.getName();

        TargetParser.ParseResult result = parser.parse(List.of(spec), IpPreference.IPV6, 4);
        assertTrue(result.ok(), () -> String.join("; ", result.errors()));
        Target target = result.targets().get(0);

        assertEquals(AddressFamily.IPV6, target.family());
        assertTrue(target.original().contains("%" + loopback.getName()),
                "the user supplied scope must be preserved: " + target.original());
        Inet6Address address = assertInstanceOf(Inet6Address.class, target.address());
        assertTrue(address.getScopeId() != 0, "the scope id must be set on the address");
        assertFalse(target.cleanAddressText().contains("%"),
                "reports must keep a clean address: " + target.cleanAddressText());
    }

    @Test
    void rejectsAnUnknownScopeIdentifier() {
        TargetParser.ParseResult result = parser.parse(List.of("fe80::1%npsnosuchif0"),
                IpPreference.IPV6, 4);
        assertFalse(result.ok(), "an unknown zone must not be silently dropped");
        assertTrue(result.errors().get(0).contains("unknown IPv6 zone identifier"),
                result.errors().toString());
    }

    @Test
    void rejectsAnEmptyScopeIdentifier() {
        TargetParser.ParseResult result = parser.parse(List.of("fe80::1%"), IpPreference.IPV6, 4);
        assertFalse(result.ok());
    }

    @Test
    void rejectsZoneIdentifiersInCidrBlocks() {
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("fe80::%en0/64"));
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("fe80::1%en0/64"));
    }

    @Test
    void unbracketedAndBracketedScopedTargetsAreEquivalent() throws Exception {
        NetworkInterface loopback = loopbackInterface();
        Assumptions.assumeTrue(loopback != null, "no loopback interface available");
        TargetParser.ParseResult unbracketed = parser.parse(
                List.of("fe80::2%" + loopback.getName()), IpPreference.IPV6, 4);
        TargetParser.ParseResult bracketed = parser.parse(
                List.of("[fe80::2%" + loopback.getName() + "]"), IpPreference.IPV6, 4);
        assertTrue(unbracketed.ok(), unbracketed.errors().toString());
        assertTrue(bracketed.ok(), bracketed.errors().toString());
        assertEquals(unbracketed.targets().get(0).address(),
                bracketed.targets().get(0).address());
    }

    @Test
    void targetLimitIsEnforcedWithoutPartialAcceptance() {
        TargetParser.ParseResult result = parser.parse(
                List.of("10.0.0.1", "10.0.0.2", "10.0.0.3"), IpPreference.IPV4, 2);
        assertFalse(result.ok());
        assertEquals(2, result.targets().size());
        assertTrue(result.errors().get(0).contains("target limit"), result.errors().toString());
    }

    @Test
    void ipv4RangeBeyondTheRemainingLimitIsRejected() {
        TargetParser.ParseResult result = parser.parse(List.of("10.9.9.1-10.9.9.20"),
                IpPreference.IPV4, 5);
        assertFalse(result.ok());
        assertTrue(result.targets().isEmpty(), "no partial range may be scanned");
        assertTrue(result.errors().get(0).contains("remaining target limit"),
                result.errors().toString());
    }

    @Test
    void ipv4RangeExpansionStaysBounded() {
        TargetParser.ParseResult result = parser.parse(List.of("10.9.9.1-10.9.9.5"),
                IpPreference.IPV4, 16);
        assertTrue(result.ok(), result.errors().toString());
        assertEquals(5, result.targets().size());
    }

    @Test
    void invalidTargetLimitsAreRejectedBeforeParsing() {
        TargetParser.ParseResult zero = parser.parse(List.of("10.0.0.1"), IpPreference.IPV4, 0);
        assertFalse(zero.ok());
        assertTrue(zero.errors().get(0).contains("target limit"));
        TargetParser.ParseResult huge = parser.parse(List.of("10.0.0.1"),
                IpPreference.IPV4, TargetParser.MAX_TARGET_LIMIT + 1);
        assertFalse(huge.ok());
    }
}
