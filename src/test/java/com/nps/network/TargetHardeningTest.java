package com.nps.network;

import com.nps.models.IpPreference;
import com.nps.models.Target;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Strict input validation for targets, ports and CIDR blocks.
 *
 * <p>No test contacts a name server: the IDN test injects a deterministic lookup
 * function and every other case is rejected (or parsed) before any resolution.
 */
class TargetHardeningTest {

    private static TargetParser parser() {
        return new TargetParser(new DnsResolver(500));
    }

    private static TargetParser.ParseResult parse(String spec) {
        return parser().parse(List.of(spec), IpPreference.AUTO, 256);
    }

    @Test
    void noncanonicalIpv4FormsAreRejected() {
        for (String spec : List.of("127.1", "2130706433", "10.1", "1.2.3.4.5")) {
            TargetParser.ParseResult result = parse(spec);
            assertTrue(result.targets().isEmpty(), spec + " must not produce a target");
            assertFalse(result.errors().isEmpty(), spec + " must produce an error");
        }
    }

    @Test
    void canonicalIpv4StillParses() {
        TargetParser.ParseResult result = parse("192.0.2.10");
        assertTrue(result.errors().isEmpty(), result.errors().toString());
        assertEquals(1, result.targets().size());
        assertEquals("192.0.2.10", result.targets().get(0).address().getHostAddress());
    }

    @Test
    void nonAsciiDigitsAreRejectedInTargets() {
        TargetParser.ParseResult result = parse("\u0661\u0662\u0667.\u0660.\u0660.\u0661");
        assertTrue(result.targets().isEmpty());
        assertFalse(result.errors().isEmpty());
    }

    @Test
    void nonAsciiDigitsAreRejectedInPorts() {
        assertThrows(IllegalArgumentException.class, () -> PortParser.parse("\u0668\u0660"));
        assertThrows(IllegalArgumentException.class,
                () -> PortParser.parsePort("\u0662\u0662", "test"));
    }

    @Test
    void internationalizedHostnameIsConvertedBeforeLookup() throws Exception {
        AtomicReference<String> seen = new AtomicReference<>();
        try (DnsResolver resolver = new DnsResolver(500, 1, 2, host -> {
            seen.set(host);
            return new InetAddress[]{InetAddress.getByName("192.0.2.99")};
        }, address -> null)) {
            TargetParser.ParseResult result = new TargetParser(resolver)
                    .parse(List.of("b\u00fccher.example"), IpPreference.AUTO, 16);
            assertTrue(result.errors().isEmpty(), result.errors().toString());
            assertEquals("xn--bcher-kva.example", seen.get(),
                    "the IDN must be converted to its ASCII form before the lookup");
            assertEquals(1, result.targets().size());
            Target target = result.targets().get(0);
            assertEquals("b\u00fccher.example", target.original(),
                    "the original text is kept for display");
            assertEquals("xn--bcher-kva.example", target.hostname());
        }
    }

    @Test
    void invalidInternationalizedHostnameIsRejected() {
        TargetParser.ParseResult result = parse("b\u00fccher..example");
        assertTrue(result.targets().isEmpty());
        assertFalse(result.errors().isEmpty());
    }

    @Test
    void cidrNeverResolvesAName() {
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("example.com/24"));
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("127.1/24"));
        assertThrows(IllegalArgumentException.class, () -> Cidr.parse("192.0.2.1/33"));
    }

    @Test
    void cidrStillAcceptsValidBlocks() {
        Cidr v4 = Cidr.parse("192.0.2.0/30");
        assertEquals(2, v4.hostCount().intValue());
        Cidr v6 = Cidr.parse("2001:db8::/126");
        assertEquals(4, v6.hostCount().intValue());
    }

    @Test
    void ipv4RangeWithReversedBoundsIsRejected() {
        TargetParser.ParseResult result = parse("192.0.2.20-192.0.2.10");
        assertTrue(result.targets().isEmpty());
        assertFalse(result.errors().isEmpty());
    }
}
