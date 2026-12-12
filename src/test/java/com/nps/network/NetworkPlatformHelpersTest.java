package com.nps.network;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Deterministic fixtures for the neighbour-cache and default-route parsers.
 * The formats are the real outputs of macOS, Windows and Linux; no command runs
 * and no network access is needed.
 */
class NetworkPlatformHelpersTest {

    // ------------------------------------------------------------------
    // Neighbour cache
    // ------------------------------------------------------------------

    @Test
    void parsesMacOsNeighbourOutputWithUnpaddedOctets() {
        String output = "? (192.168.1.5) at 0:1c:42:0:0:8 on en0 ifscope [ethernet]\n";
        byte[] mac = NeighborCache.parse(output, "192.168.1.5");
        assertNotNull(mac);
        assertEquals("00:1c:42:00:00:08", NeighborCache.format(mac));
    }

    @Test
    void parsesWindowsNeighbourOutputWithHyphens() {
        String output = """
                Interface: 192.168.1.20 --- 0x7
                  Internet Address      Physical Address      Type
                  192.168.1.5           00-1c-42-00-00-08     dynamic
                """;
        byte[] mac = NeighborCache.parse(output, "192.168.1.5");
        assertNotNull(mac);
        assertEquals("00:1c:42:00:00:08", NeighborCache.format(mac));
    }

    @Test
    void parsesLinuxNeighbourOutput() {
        String output = "192.168.1.5           ether   00:1c:42:00:00:08   C          enp0s3\n";
        byte[] mac = NeighborCache.parse(output, "192.168.1.5");
        assertNotNull(mac);
        assertEquals("00:1c:42:00:00:08", NeighborCache.format(mac));
    }

    @Test
    void doesNotMatchAnAddressThatIsOnlyASubstring() {
        String output = "? (10.0.0.10) at 0:1c:42:0:0:8 on en0 ifscope [ethernet]\n";
        assertNull(NeighborCache.parse(output, "10.0.0.1"),
                "10.0.0.1 must not match the entry for 10.0.0.10");
        assertNotNull(NeighborCache.parse(output, "10.0.0.10"));
    }

    @Test
    void incompleteEntriesAreIgnored() {
        String output = "? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]\n";
        assertNull(NeighborCache.parse(output, "192.168.1.9"));
        assertNull(NeighborCache.parse("? (192.168.1.9) at <incomplete>\n", "192.168.1.9"));
    }

    @Test
    void malformedMacAddressesAreRejected() {
        assertNull(NeighborCache.parseMac("00:1c:42:00:00"));
        assertNull(NeighborCache.parseMac("00:1c:42:00:00:08:09"));
        assertNull(NeighborCache.parseMac("zz:1c:42:00:00:08"));
        assertNull(NeighborCache.parseMac("00:1c:42:00:00:000"));
    }

    // ------------------------------------------------------------------
    // Default route
    // ------------------------------------------------------------------

    @Test
    void macOsRouteGetIsParsed() {
        String output = """
                   route to: default
                destination: default
                       mask: default
                    gateway: 192.168.1.1
                  interface: en0
                      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
                """;
        Optional<InetAddress> gateway = DefaultRoute.parseMacRoute(output);
        assertTrue(gateway.isPresent());
        assertEquals("192.168.1.1", gateway.get().getHostAddress());
    }

    @Test
    void macOsNetstatUsesTheDefaultRow() {
        String output = """
                Routing tables

                Internet:
                Destination        Gateway            Flags        Netif Expire
                default            192.168.1.1        UGScg          en0
                10.0.0.0/8         10.1.1.1           UGSc           utun3
                """;
        Optional<InetAddress> gateway = DefaultRoute.parseMacNetstat(output);
        assertTrue(gateway.isPresent());
        assertEquals("192.168.1.1", gateway.get().getHostAddress());
    }

    @Test
    void windowsRouteIsParsedWithoutEnglishHeadings() {
        // German headings: the parser must not depend on the localized text.
        String output = """
                ===========================================================================
                Schnittstellenliste
                  7...00 1c 42 00 00 08 ......Intel(R) Ethernet Connection
                  1...........................Software Loopback Interface 1
                ===========================================================================
                IPv4-Routentabelle
                ===========================================================================
                  Netzwerkziel    Netzwerkmaske        Gateway    Schnittstelle Metrik
                          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     35
                          0.0.0.0          0.0.0.0         10.0.0.1        10.0.0.20      5
                ===========================================================================
                """;
        Optional<InetAddress> gateway = DefaultRoute.parseWindowsRoute(output);
        assertTrue(gateway.isPresent());
        assertEquals("10.0.0.1", gateway.get().getHostAddress(),
                "the default route with the lowest metric must win");
    }

    @Test
    void windowsRouteSkipsAZeroGateway() {
        String output = """
                          0.0.0.0          0.0.0.0       0.0.0.0      192.168.1.20      5
                          0.0.0.0          0.0.0.0    192.168.1.1      192.168.1.20     25
                """;
        Optional<InetAddress> gateway = DefaultRoute.parseWindowsRoute(output);
        assertTrue(gateway.isPresent());
        assertEquals("192.168.1.1", gateway.get().getHostAddress());
    }

    @Test
    void windowsRouteWithoutDefaultReturnsEmpty() {
        String output = """
                          192.168.1.0    255.255.255.0         On-link      192.168.1.20    281
                """;
        assertTrue(DefaultRoute.parseWindowsRoute(output).isEmpty());
    }

    @Test
    void emptyOutputProducesNoGateway() {
        assertTrue(DefaultRoute.parseMacRoute("").isEmpty());
        assertTrue(DefaultRoute.parseMacNetstat(null).isEmpty());
        assertTrue(DefaultRoute.parseWindowsRoute("   \n").isEmpty());
        assertFalse(DefaultRoute.parseWindowsRoute(" 0.0.0.0 0.0.0.0 not-an-ip x 1").isPresent());
    }

    /**
     * A child that writes more than a pipe buffer must not deadlock the caller.
     * The captured text is bounded, and the command still finishes normally.
     */
    @Test
    void largeChildOutputIsDrainedWhileTheChildRuns() {
        String java = Path.of(System.getProperty("java.home"), "bin",
                isWindows() ? "java.exe" : "java").toString();
        String classpath = System.getProperty("surefire.test.class.path",
                System.getProperty("java.class.path"));
        String output = DefaultRoute.run(List.of(java, "-cp", classpath,
                "com.nps.support.BulkOutputMain", "20000"));
        assertTrue(output.startsWith(com.nps.support.BulkOutputMain.LINE),
                "child output must be captured, got: "
                        + output.substring(0, Math.min(80, output.length())));
        assertTrue(output.length() <= 64 * 1024,
                "captured output must stay bounded, got: " + output.length());
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT)
                .startsWith("windows");
    }
}
