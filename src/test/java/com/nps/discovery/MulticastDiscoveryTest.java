package com.nps.discovery;

import com.nps.exceptions.CapabilityException;
import com.nps.scanner.ScanControl;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Deterministic multicast packet semantics; live multicast is verified separately. */
class MulticastDiscoveryTest {

    private static int unsigned(byte[] data, int index) {
        return data[index] & 0xFF;
    }

    @Test
    void mdnsQueryIsAValidDnsWireFormatQuery() {
        byte[] query = MulticastDiscovery.payload(MulticastDiscovery.Protocol.MDNS);
        assertEquals(0, unsigned(query, 0), "mDNS transaction id must be zero");
        assertEquals(0, unsigned(query, 1));
        assertEquals(0x00, unsigned(query, 2), "flags must be a standard query");
        assertEquals(0x00, unsigned(query, 3));
        assertEquals(0, unsigned(query, 4), "QDCOUNT high");
        assertEquals(1, unsigned(query, 5), "exactly one question");
        for (int i = 6; i < 12; i++) {
            assertEquals(0, unsigned(query, i), "no answers/authority/additional records");
        }
        int index = 12;
        List<String> labels = new java.util.ArrayList<>();
        while (unsigned(query, index) != 0) {
            int length = unsigned(query, index);
            assertTrue(length <= 63, "DNS labels are at most 63 bytes");
            labels.add(new String(query, index + 1, length, StandardCharsets.US_ASCII));
            index += length + 1;
        }
        assertEquals(List.of("_services", "_dns-sd", "_udp", "local"), labels);
        assertEquals(0, unsigned(query, index), "name terminator");
        assertEquals(0, unsigned(query, index + 1));
        assertEquals(12, unsigned(query, index + 2), "QTYPE PTR");
        assertEquals(0, unsigned(query, index + 3));
        assertEquals(1, unsigned(query, index + 4), "QCLASS IN");
        assertEquals(index + 5, query.length, "no trailing bytes");
    }

    @Test
    void ssdpRequestIsARealMulticastMSearch() {
        String request = new String(MulticastDiscovery.payload(MulticastDiscovery.Protocol.SSDP),
                StandardCharsets.US_ASCII);
        assertTrue(request.startsWith("M-SEARCH * HTTP/1.1\r\n"), request);
        assertTrue(request.contains("HOST: 239.255.255.250:1900\r\n"), request);
        assertTrue(request.contains("MAN: \"ssdp:discover\"\r\n"), request);
        assertTrue(request.contains("MX: 1\r\n"), request);
        assertTrue(request.endsWith("\r\n\r\n"), "a request must end with an empty line");
        assertEquals("239.255.255.250", MulticastDiscovery.Protocol.SSDP.ipv4Group());
        assertEquals(1900, MulticastDiscovery.Protocol.SSDP.port());
        assertEquals(4, MulticastDiscovery.Protocol.SSDP.ttl());
    }

    @Test
    void groupAddressesAndHopsFollowTheStandards() {
        assertEquals("224.0.0.251", MulticastDiscovery.Protocol.MDNS.ipv4Group());
        assertEquals("ff02::fb", MulticastDiscovery.Protocol.MDNS.ipv6Group());
        assertEquals(5353, MulticastDiscovery.Protocol.MDNS.port());
        assertEquals(255, MulticastDiscovery.Protocol.MDNS.ttl());
    }

    private static byte[] dnsName(String name) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (String label : name.split("\\.")) {
            out.write(label.length());
            out.writeBytes(label.getBytes(StandardCharsets.US_ASCII));
        }
        out.write(0);
        return out.toByteArray();
    }

    /** A minimal, structurally valid mDNS response with one PTR answer. */
    private static byte[] mdnsAnswer() {
        byte[] name = dnsName("_http._tcp.local");
        byte[] data = new byte[12 + 1 + 10 + name.length];
        data[2] = (byte) 0x84; // QR set + authoritative answer
        data[7] = 1;           // ANCOUNT = 1
        int offset = 12;
        data[offset++] = 0;    // root name
        // TYPE PTR (12), CLASS IN (1), TTL 120, RDLENGTH = name length
        data[offset++] = 0;
        data[offset++] = 12;
        data[offset++] = 0;
        data[offset++] = 1;
        data[offset++] = 0;
        data[offset++] = 0;
        data[offset++] = 0;
        data[offset++] = 120;
        data[offset++] = 0;
        data[offset++] = (byte) name.length;
        System.arraycopy(name, 0, data, offset, name.length);
        return data;
    }

    @Test
    void onlyPlausibleRepliesFromTheServicePortAreAccepted() throws Exception {
        InetAddress source = InetAddress.getByName("192.0.2.10");
        byte[] mdnsAnswer = mdnsAnswer();
        assertTrue(MulticastDiscovery.isValidResponse(MulticastDiscovery.Protocol.MDNS,
                source, 5353, mdnsAnswer, mdnsAnswer.length));
        assertFalse(MulticastDiscovery.isValidResponse(MulticastDiscovery.Protocol.MDNS,
                source, 5353, new byte[12], 12), "a query (QR clear) is not an answer");
        assertFalse(MulticastDiscovery.isValidResponse(MulticastDiscovery.Protocol.MDNS,
                source, 9999, mdnsAnswer, mdnsAnswer.length), "wrong source port");

        byte[] ssdpReply = ("HTTP/1.1 200 OK\r\n"
                + "ST: upnp:rootdevice\r\n"
                + "USN: uuid:device-1::upnp:rootdevice\r\n"
                + "LOCATION: http://192.0.2.10/desc.xml\r\n"
                + "\r\n").getBytes(StandardCharsets.US_ASCII);
        assertTrue(MulticastDiscovery.isValidResponse(MulticastDiscovery.Protocol.SSDP,
                source, 1900, ssdpReply, ssdpReply.length));
        assertFalse(MulticastDiscovery.isValidResponse(MulticastDiscovery.Protocol.SSDP,
                source, 1900, "NOTIFY * HTTP/1.1".getBytes(StandardCharsets.US_ASCII), 17));
        assertFalse(MulticastDiscovery.isValidResponse(MulticastDiscovery.Protocol.SSDP,
                InetAddress.getByName("239.255.255.250"), 1900, ssdpReply, ssdpReply.length),
                "a multicast source is not a unicast reply");
    }

    @Test
    void malformedMulticastRepliesAreRejectedBoundsAndLoopsIncluded() throws Exception {
        InetAddress source = InetAddress.getByName("192.0.2.10");
        byte[] valid = mdnsAnswer();

        byte[] loop = valid.clone();
        int answerName = 12;
        loop[answerName] = (byte) 0xC0;
        loop[answerName + 1] = 0x0C; // pointer to itself
        assertFalse(MulticastDiscovery.isValidResponse(MulticastDiscovery.Protocol.MDNS,
                source, 5353, loop, loop.length), "a compression loop must be rejected");

        byte[] tooMany = valid.clone();
        tooMany[5] = (byte) 0xFF; // QDCOUNT 255 alone already exceeds the record bound
        assertFalse(MulticastDiscovery.validateMdns(tooMany, tooMany.length));

        byte[] truncated = valid.clone();
        truncated[2] = (byte) 0x82; // TC set
        assertFalse(MulticastDiscovery.validateMdns(truncated, truncated.length));

        byte[] unsupported = valid.clone();
        unsupported[13] = 0;
        unsupported[14] = 99; // TYPE 99 is not a supported mDNS record
        assertFalse(MulticastDiscovery.validateMdns(unsupported, unsupported.length));

        byte[] big = new byte[9001];
        big[2] = (byte) 0x84;
        big[7] = 1;
        assertFalse(MulticastDiscovery.validateMdns(big, big.length), "oversized message");

        byte[] noUsn = ("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        assertFalse(MulticastDiscovery.validateSsdp(noUsn, noUsn.length));

        byte[] duplicate = ("HTTP/1.1 200 OK\r\nST: a\r\nST: b\r\nUSN: x\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        assertFalse(MulticastDiscovery.validateSsdp(duplicate, duplicate.length));

        byte[] badStatus = ("HTTP/1.1 500 Error\r\nST: a\r\nUSN: x\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        assertFalse(MulticastDiscovery.validateSsdp(badStatus, badStatus.length));

        byte[] badLocation = ("HTTP/1.1 200 OK\r\nST: a\r\nUSN: x\r\n"
                + "LOCATION: file:///etc/passwd\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
        assertFalse(MulticastDiscovery.validateSsdp(badLocation, badLocation.length));
    }

    @Test
    void unknownInterfaceFailsWithAnActionableError() {
        MulticastDiscovery discovery = new MulticastDiscovery();
        CapabilityException error = assertThrows(CapabilityException.class,
                () -> discovery.discover(MulticastDiscovery.Protocol.MDNS, "nps-no-such-interface",
                        200, new ScanControl()));
        assertTrue(error.getMessage().contains("interface not found"), error.getMessage());
    }

    @Test
    void protocolNamesAreValidated() {
        assertEquals(MulticastDiscovery.Protocol.MDNS,
                MulticastDiscovery.Protocol.parse("bonjour"));
        assertEquals(MulticastDiscovery.Protocol.SSDP,
                MulticastDiscovery.Protocol.parse("upnp"));
        assertThrows(IllegalArgumentException.class,
                () -> MulticastDiscovery.Protocol.parse("carrier-pigeon"));
    }

    private static byte[] ssdpResponse(String usn, String st) {
        String response = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\n"
                + "ST: " + st + "\r\nUSN: " + usn + "\r\n"
                + "LOCATION: http://127.0.0.1:49152/description.xml\r\n\r\n";
        return response.getBytes(StandardCharsets.ISO_8859_1);
    }

    @Test
    void mdnsDeduplicatesCompleteResponsesNotTheSender() {
        byte[] first = mdnsAnswer();
        byte[] duplicate = first.clone();
        byte[] different = first.clone();
        different[different.length - 1] = (byte) (different[different.length - 1] ^ 0x01);
        InetAddress source = InetAddress.getLoopbackAddress();
        String key = MulticastDiscovery.responseKey(MulticastDiscovery.Protocol.MDNS,
                source, first, first.length);
        assertEquals(key, MulticastDiscovery.responseKey(MulticastDiscovery.Protocol.MDNS,
                source, duplicate, duplicate.length), "an identical packet is a duplicate");
        assertFalse(key.equals(MulticastDiscovery.responseKey(
                MulticastDiscovery.Protocol.MDNS, source, different, different.length)),
                "a different service record from the same responder must survive");
    }

    @Test
    void ssdpDeduplicatesByDeviceIdentityNotSourceAddress() {
        byte[] first = ssdpResponse("uuid:device-a::upnp:rootdevice", "upnp:rootdevice");
        byte[] second = ssdpResponse("uuid:device-b::upnp:rootdevice", "upnp:rootdevice");
        InetAddress shared = InetAddress.getLoopbackAddress();
        String firstKey = MulticastDiscovery.responseKey(MulticastDiscovery.Protocol.SSDP,
                shared, first, first.length);
        String secondKey = MulticastDiscovery.responseKey(MulticastDiscovery.Protocol.SSDP,
                shared, second, second.length);
        assertFalse(firstKey.equals(secondKey),
                "two devices behind one address have distinct USNs");
        assertEquals(firstKey, MulticastDiscovery.responseKey(MulticastDiscovery.Protocol.SSDP,
                shared, first.clone(), first.length), "the same USN+ST is a duplicate");
    }
}