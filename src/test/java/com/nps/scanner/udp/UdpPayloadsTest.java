package com.nps.scanner.udp;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UdpPayloadsTest {

    @Test
    void mdnsQueryIsValidDnsWireFormat() {
        byte[] payload = UdpPayloads.payloadFor(5353);
        assertEquals(0, payload[0]);
        assertEquals(0, payload[1]);
        assertEquals(0, payload[2] & 0xFF, "standard query");
        assertEquals(1, ((payload[4] & 0xFF) << 8) | (payload[5] & 0xFF), "QDCOUNT must be 1");

        List<String> labels = new ArrayList<>();
        int index = 12;
        while (payload[index] != 0) {
            int length = payload[index] & 0xFF;
            assertTrue(length > 0 && length <= 63, "DNS label length must be 1..63");
            labels.add(new String(payload, index + 1, length, StandardCharsets.US_ASCII));
            index += length + 1;
        }
        index++;
        assertEquals(List.of("_services", "_dns-sd", "_udp", "local"), labels);
        assertEquals(12, ((payload[index] & 0xFF) << 8) | (payload[index + 1] & 0xFF),
                "QTYPE must be PTR");
        assertEquals(1, ((payload[index + 2] & 0xFF) << 8) | (payload[index + 3] & 0xFF),
                "QCLASS must be IN");
        assertEquals(index + 4, payload.length, "no trailing bytes after the question");
    }

    @Test
    void dnsQueryIsWellFormed() {
        byte[] payload = UdpPayloads.payloadFor(53);
        assertEquals(17, payload.length);
        assertEquals(0x01, payload[2] & 0xFF);
        assertEquals(1, ((payload[4] & 0xFF) << 8) | (payload[5] & 0xFF));
        assertEquals(0x00, payload[payload.length - 4]);
        assertEquals(0x02, payload[payload.length - 3], "QTYPE NS");
        assertEquals(0x00, payload[payload.length - 2]);
        assertEquals(0x01, payload[payload.length - 1], "QCLASS IN");
    }

    @Test
    void ntpRequestIsClientMode() {
        byte[] payload = UdpPayloads.payloadFor(123);
        assertEquals(48, payload.length);
        assertEquals(0x23, payload[0] & 0xFF, "LI=0, VN=4, Mode=3");
        for (int i = 1; i < payload.length; i++) {
            assertEquals(0, payload[i], "unset NTP fields must be zero");
        }
    }

    @Test
    void ssdpProbeIsACompleteMSearch() {
        String payload = new String(UdpPayloads.payloadFor(1900), StandardCharsets.US_ASCII);
        assertTrue(payload.startsWith("M-SEARCH * HTTP/1.1\r\n"));
        assertTrue(payload.contains("HOST: 239.255.255.250:1900\r\n"));
        assertTrue(payload.contains("MAN: \"ssdp:discover\"\r\n"));
        assertTrue(payload.contains("ST: upnp:rootdevice\r\n"));
        assertTrue(payload.endsWith("\r\n\r\n"));
    }

    @Test
    void ripTableRequestIsNotSent() {
        byte[] payload = UdpPayloads.payloadFor(520);
        assertEquals(1, payload.length, "port 520 must fall back to the generic one-byte probe");
        assertEquals(0, payload[0]);
        assertFalse(UdpPayloads.isServiceProbe(520));
        assertFalse(UdpPayloads.describeProbe(520).toLowerCase().contains("rip"));
    }

    @Test
    void genericProbeIsConservative() {
        assertEquals(1, UdpPayloads.payloadFor(5000).length);
        assertFalse(UdpPayloads.isServiceProbe(5000));
    }

    @Test
    void longDnsLabelIsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> UdpPayloads.writeName(new java.io.ByteArrayOutputStream(), "a".repeat(64) + ".local"));
    }
}
