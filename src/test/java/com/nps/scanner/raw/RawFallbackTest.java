package com.nps.scanner.raw;

import com.nps.exceptions.CapabilityException;
import com.nps.models.ScanTechnique;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RawFallbackTest {

    private static RawBackendStatus available() {
        return RawBackendStatus.available("1.10.5", "en0", "capture privileges verified",
                List.of("en0"));
    }

    private static RawBackendStatus unavailable() {
        return RawBackendStatus.unavailable(RawBackendStatus.Kind.INSUFFICIENT_PRIVILEGES,
                "packet capture permission denied on en0", "grant BPF access", List.of("en0"));
    }

    @Test
    void availableBackendRunsTheRequestedTechnique() {
        RawFallback.Resolution resolution =
                RawFallback.resolve(ScanTechnique.TCP_SYN, available(), null);
        assertEquals(ScanTechnique.TCP_SYN, resolution.requested());
        assertEquals(ScanTechnique.TCP_SYN, resolution.effective());
        assertFalse(resolution.fallbackApplied());
    }

    @Test
    void unavailableBackendWithoutFallbackFailsWithItsPrerequisite() {
        CapabilityException error = assertThrows(CapabilityException.class,
                () -> RawFallback.resolve(ScanTechnique.TCP_SYN, unavailable(), null));
        assertTrue(error.getMessage().contains("unavailable"), error.getMessage());
        assertTrue(error.getMessage().contains("permission denied"), error.getMessage());
        assertTrue(error.prerequisite().contains("grant BPF access"), error.prerequisite());
    }

    @Test
    void explicitFallbackUsesTcpConnectAndKeepsBothTechniques() {
        RawFallback.Resolution resolution =
                RawFallback.resolve(ScanTechnique.TCP_FIN, unavailable(), "tcp-connect");
        assertTrue(resolution.fallbackApplied());
        assertEquals(ScanTechnique.TCP_FIN, resolution.requested());
        assertEquals(ScanTechnique.TCP_CONNECT, resolution.effective());
        assertTrue(resolution.reason().contains("never as fin scans"), resolution.reason());
    }

    @Test
    void unsupportedFallbackValuesAreRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> RawFallback.resolve(ScanTechnique.TCP_SYN, unavailable(), "udp"));
        assertThrows(IllegalArgumentException.class,
                () -> RawFallback.resolve(ScanTechnique.TCP_SYN, available(), "udp"));
    }

    @Test
    void socketTechniquesNeedNoFallback() {
        RawFallback.Resolution resolution =
                RawFallback.resolve(ScanTechnique.TCP_CONNECT, null, "tcp-connect");
        assertFalse(resolution.fallbackApplied());
        assertEquals(ScanTechnique.TCP_CONNECT, resolution.effective());
    }
}
