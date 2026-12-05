package com.nps;

import com.nps.network.PortParser;
import com.nps.network.PortPresets;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PortParserTest {

    @Test
    void parsesCommaSeparatedPortsSortedAndDeduplicated() {
        assertEquals(List.of(22, 80, 443), PortParser.parse("443,22,80,22"));
    }

    @Test
    void parsesRangesAndMix() {
        assertEquals(List.of(1, 2, 3, 7, 80), PortParser.parse("1-3,7,80"));
    }

    @Test
    void parsesFullRange() {
        List<Integer> ports = PortParser.parse("1-65535");
        assertEquals(65_535, ports.size());
        assertEquals(1, ports.get(0));
        assertEquals(65_535, ports.get(ports.size() - 1));
    }

    @Test
    void presetSizesAreStable() {
        assertEquals(36, PortPresets.preset("common").size());
        assertEquals(100, PortPresets.preset("top100").size());
        assertEquals(1000, PortPresets.preset("top1000").size());
        assertEquals(65_535, PortPresets.preset("full").size());
        assertEquals(100, PortParser.parse("top100").size());
        assertEquals(1000, PortParser.parse("top1000").size());
        assertEquals(36, PortParser.parse("common").size());
    }

    @Test
    void presetsAreSortedAndDeduplicated() {
        List<Integer> ports = PortPresets.preset("top1000");
        for (int i = 1; i < ports.size(); i++) {
            assertTrue(ports.get(i) > ports.get(i - 1), "preset must be strictly ascending");
        }
    }

    @Test
    void commonPortsIncludeCoreServices() {
        List<Integer> common = PortPresets.preset("common");
        assertTrue(common.containsAll(List.of(22, 23, 25, 53, 80, 443, 445, 3306, 3389, 5432, 6379)));
    }

    @Test
    void rejectsInvalidPorts() {
        assertThrows(IllegalArgumentException.class, () -> PortParser.parse("0"));
        assertThrows(IllegalArgumentException.class, () -> PortParser.parse("65536"));
        assertThrows(IllegalArgumentException.class, () -> PortParser.parse("abc"));
        assertThrows(IllegalArgumentException.class, () -> PortParser.parse("100-50"));
        assertThrows(IllegalArgumentException.class, () -> PortParser.parse(""));
        assertThrows(IllegalArgumentException.class, () -> PortParser.parse("22,,80-"));
        assertThrows(IllegalArgumentException.class, () -> PortParser.parse("1--2"));
    }

    @Test
    void describeCompressesRanges() {
        assertEquals("22,80,100-102", PortParser.describe(List.of(22, 80, 100, 101, 102)));
        assertEquals("1-65535 (full)", PortParser.describe(PortParser.parse("1-65535")));
    }

    @Test
    void knowsPresetNames() {
        assertTrue(PortPresets.isPreset("common"));
        assertTrue(PortPresets.isPreset("TOP1000"));
        assertTrue(PortPresets.isPreset("full"));
        assertTrue(!PortPresets.isPreset("22"));
    }

    @Test
    void serviceNamesDoNotCrossProtocols() {
        assertEquals("http", PortPresets.serviceName(80, "tcp").orElseThrow());
        assertEquals("domain", PortPresets.serviceName(53, "udp").orElseThrow());
        assertTrue(PortPresets.serviceName(9999, "udp").isEmpty());
    }
}
