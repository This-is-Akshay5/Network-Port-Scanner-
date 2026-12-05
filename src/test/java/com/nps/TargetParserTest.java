package com.nps;

import com.nps.models.AddressFamily;
import com.nps.models.IpPreference;
import com.nps.models.Target;
import com.nps.network.DnsResolver;
import com.nps.network.TargetParser;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TargetParserTest {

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

    @Test
    void parsesSingleIpv4() {
        TargetParser.ParseResult result = parser.parse(List.of("192.168.1.10"), IpPreference.AUTO, 64);
        assertTrue(result.ok(), () -> String.join("; ", result.errors()));
        assertEquals(1, result.targets().size());
        Target target = result.targets().get(0);
        assertEquals("192.168.1.10", target.cleanAddressText());
        assertEquals(AddressFamily.IPV4, target.family());
        assertTrue(target.hostname() == null);
    }

    @Test
    void parsesIpv6LiteralAndBrackets() {
        TargetParser.ParseResult result = parser.parse(
                List.of("::1", "[2001:db8::5]"), IpPreference.IPV6, 64);
        assertTrue(result.ok(), () -> String.join("; ", result.errors()));
        assertEquals(2, result.targets().size());
        assertEquals(AddressFamily.IPV6, result.targets().get(0).family());
        assertEquals("2001:db8:0:0:0:0:0:5", result.targets().get(1).cleanAddressText());
    }

    @Test
    void parsesIpv4CidrExcludingNetworkAndBroadcast() {
        TargetParser.ParseResult result = parser.parse(List.of("192.168.5.0/30"),
                IpPreference.IPV4, 16);
        assertTrue(result.ok(), () -> String.join("; ", result.errors()));
        List<String> addresses = result.targets().stream()
                .map(Target::cleanAddressText).toList();
        assertEquals(List.of("192.168.5.1", "192.168.5.2"), addresses);
    }

    @Test
    void parsesSlashThirtyOneAndThirtyTwo() {
        TargetParser.ParseResult thirtyOne = parser.parse(List.of("10.0.0.4/31"),
                IpPreference.IPV4, 16);
        assertEquals(2, thirtyOne.targets().size());
        TargetParser.ParseResult thirtyTwo = parser.parse(List.of("10.0.0.4/32"),
                IpPreference.IPV4, 16);
        assertEquals(1, thirtyTwo.targets().size());
    }

    @Test
    void parsesIpv6Cidr() {
        TargetParser.ParseResult result = parser.parse(List.of("2001:db8::/126"),
                IpPreference.IPV6, 16);
        assertTrue(result.ok(), () -> String.join("; ", result.errors()));
        assertEquals(4, result.targets().size());
        assertTrue(result.targets().stream().allMatch(t -> t.family() == AddressFamily.IPV6));
    }

    @Test
    void parsesIpv4ShortAndLongRanges() {
        TargetParser.ParseResult shortRange = parser.parse(List.of("10.1.1.10-12"),
                IpPreference.IPV4, 16);
        assertEquals(3, shortRange.targets().size());
        TargetParser.ParseResult longRange = parser.parse(List.of("10.1.1.250-10.1.2.1"),
                IpPreference.IPV4, 16);
        assertEquals(8, longRange.targets().size());
    }

    @Test
    void rejectsReversedRange() {
        TargetParser.ParseResult result = parser.parse(List.of("10.0.0.9-10.0.0.2"),
                IpPreference.IPV4, 16);
        assertFalse(result.ok());
        assertTrue(result.errors().get(0).contains("start exceeds end"));
    }

    @Test
    void deduplicatesTargetsInOrder() {
        TargetParser.ParseResult result = parser.parse(
                List.of("10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.1/32"), IpPreference.IPV4, 16);
        assertEquals(2, result.targets().size());
    }

    @Test
    void rejectsCidrBeyondTargetLimit() {
        TargetParser.ParseResult result = parser.parse(List.of("192.168.0.0/24"),
                IpPreference.IPV4, 10);
        assertFalse(result.ok());
        assertTrue(result.errors().get(0).contains("exceeds the target limit"));
    }

    @Test
    void refusesUnrestrictedPrefixes() {
        TargetParser.ParseResult v4 = parser.parse(List.of("10.0.0.0/7"),
                IpPreference.IPV4, TargetParser.MAX_TARGET_LIMIT);
        assertTrue(v4.errors().get(0).contains("unrestricted"));
        TargetParser.ParseResult v6 = parser.parse(List.of("2001:db8::/32"),
                IpPreference.IPV6, TargetParser.MAX_TARGET_LIMIT);
        assertTrue(v6.errors().get(0).contains("unrestricted"));
    }

    @Test
    void rejectsMalformedAddresses() {
        assertFalse(parser.parse(List.of("999.1.1.1"), IpPreference.AUTO, 16).ok());
        assertFalse(parser.parse(List.of("01.2.3.4"), IpPreference.AUTO, 16).ok());
        assertFalse(parser.parse(List.of("not a target!"), IpPreference.AUTO, 16).ok());
        assertFalse(parser.parse(List.of("10.0.0.1-999"), IpPreference.AUTO, 16).ok());
        assertFalse(parser.parse(List.of("10.0.0.0/99"), IpPreference.AUTO, 16).ok());
        assertFalse(parser.parse(List.of("2001:zz::1"), IpPreference.AUTO, 16).ok());
    }

    @Test
    void resolvesHostnameToAllAddresses() {
        TargetParser.ParseResult result = parser.parse(List.of("localhost"),
                IpPreference.AUTO, 16);
        assertTrue(result.ok(), () -> String.join("; ", result.errors()));
        assertFalse(result.targets().isEmpty());
        assertTrue(result.targets().stream().allMatch(t -> t.original().equals("localhost")));
    }

    @Test
    void familyPreferenceExcludesTargets() {
        TargetParser.ParseResult result = parser.parse(List.of("192.168.1.1"),
                IpPreference.IPV6, 16);
        assertFalse(result.ok());
        assertFalse(result.warnings().isEmpty());
    }

    @Test
    void parsesHostlistFileWithCommentsAndBom(@TempDir Path temp) throws Exception {
        Path file = temp.resolve("hosts.txt");
        Files.writeString(file, "\uFEFF# comment\n192.168.1.1\n\n10.0.0.0/31  # inline\n"
                + "192.168.1.1\nnot-a-valid-host!!\n");
        TargetParser.ParseResult result = parser.parseHostlist(file, IpPreference.IPV4, 16);
        assertTrue(result.errors().isEmpty(), () -> String.join("; ", result.errors()));
        assertEquals(3, result.targets().size());
        assertFalse(result.warnings().isEmpty());
    }

    @Test
    void rejectsMissingHostlistFile(@TempDir Path temp) {
        TargetParser.ParseResult result = parser.parseHostlist(temp.resolve("missing.txt"),
                IpPreference.AUTO, 16);
        assertFalse(result.ok());
        assertTrue(result.errors().get(0).contains("not found"));
    }

    @Test
    void rejectsOversizedHostlist(@TempDir Path temp) throws Exception {
        Path file = temp.resolve("big.txt");
        Files.writeString(file, "1.1.1.1\n".repeat(200_001));
        TargetParser.ParseResult result = parser.parseHostlist(file, IpPreference.AUTO, 16);
        assertFalse(result.ok());
        assertTrue(result.errors().get(0).contains("200000"));
    }

    @Test
    void splitSpecsHandlesIpv6Commas() {
        assertEquals(List.of("::1", "10.0.0.1"), TargetParser.splitSpecs(" ::1 , 10.0.0.1 "));
    }

    @Test
    void cidrRejectsInvalidMasks() {
        assertThrows(IllegalArgumentException.class, () -> com.nps.network.Cidr.parse("10.0.0.0/33"));
        assertThrows(IllegalArgumentException.class, () -> com.nps.network.Cidr.parse("10.0.0.0/"));
        assertThrows(IllegalArgumentException.class, () -> com.nps.network.Cidr.parse("10.0.0.0"));
        assertThrows(IllegalArgumentException.class, () -> com.nps.network.Cidr.parse("2001:db8::/129"));
    }
}
