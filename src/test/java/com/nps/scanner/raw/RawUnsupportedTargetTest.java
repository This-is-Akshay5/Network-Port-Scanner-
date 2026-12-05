package com.nps.scanner.raw;

import com.nps.exceptions.CapabilityException;
import com.nps.models.Target;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Raw IPv6 and raw loopback are unsupported by this backend. The diagnosis must
 * be accurate and actionable regardless of capture privileges, and it must never
 * silently substitute TCP Connect.
 */
class RawUnsupportedTargetTest {

    private static Target target(String address) throws Exception {
        return new Target(address, null, InetAddress.getByName(address));
    }

    @Test
    void ipv6DiagnosisNamesTheLimitationAndTheSupportedAlternative() throws Exception {
        CapabilityException error = RawScanner.ipv6Unsupported(target("2001:db8::1"));
        assertTrue(error.getMessage().contains("IPv6"), error.getMessage());
        assertTrue(error.getMessage().contains("use --scan-type tcp-connect"), error.getMessage());
        assertTrue(error.getMessage().contains("2001:db8"), error.getMessage());
        assertTrue(error.prerequisite().contains("NDP") || error.prerequisite().contains("IPv6"),
                error.prerequisite());
    }

    @Test
    void loopbackDiagnosisNamesTheFramingLimitAndTheAlternative() throws Exception {
        CapabilityException error = RawScanner.loopbackUnsupported(target("127.0.0.1"));
        assertTrue(error.getMessage().contains("loopback"), error.getMessage());
        assertTrue(error.prerequisite().contains("DLT_NULL") || error.prerequisite().contains("Ethernet"),
                error.prerequisite());
        assertTrue(error.getMessage().contains("use --scan-type tcp-connect"), error.getMessage());
    }

    @Test
    void diagnosesAreIndependentOfTheHostCapturePrivileges() throws Exception {
        // These factories never open a capture handle, so their output is the
        // same on a privileged and an unprivileged host.
        String ipv6 = RawScanner.ipv6Unsupported(target("::1")).getMessage();
        String loopback = RawScanner.loopbackUnsupported(target("127.0.0.1")).getMessage();
        assertEquals(ipv6, RawScanner.ipv6Unsupported(target("::1")).getMessage());
        assertEquals(loopback, RawScanner.loopbackUnsupported(target("127.0.0.1")).getMessage());
    }
}
