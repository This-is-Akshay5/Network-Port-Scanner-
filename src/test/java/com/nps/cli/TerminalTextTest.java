package com.nps.cli;

import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanResult;
import com.nps.models.ScanTechnique;
import com.nps.models.ServiceInfo;
import com.nps.models.Target;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Terminal control injection from network-derived text. */
class TerminalTextTest {

    private static final String ESC = "\u001B";
    private static final String BEL = "\u0007";

    @Test
    void stripsAnsiCsiOscAndControlCharacters() {
        String hostile = ESC + "[31mRED" + ESC + "[0m "
                + ESC + "]0;window title" + BEL + " x"
                + "\b\b\b\u0000\u0001\u007F";
        String safe = TerminalText.singleLine(hostile);
        assertFalse(safe.contains(ESC), safe);
        assertFalse(safe.contains(BEL), safe);
        assertFalse(safe.contains("window title"), safe);
        assertTrue(safe.contains("RED"), safe);
    }

    @Test
    void handlesNewlinesAndBidiControls() {
        String hostile = "line1\r\nline2\u202Etxt.exe\u2066";
        String safe = TerminalText.safe(hostile);
        assertFalse(safe.contains("\r"), safe);
        assertFalse(safe.contains("\u202E"), safe);
        assertFalse(safe.contains("\u2066"), safe);
        String oneLine = TerminalText.singleLine(hostile);
        assertFalse(oneLine.contains("\n"), oneLine);
    }

    @Test
    void boundsTheDisplayedLength() {
        String longBanner = "A".repeat(5000);
        assertEquals(TerminalText.MAX_LENGTH, TerminalText.singleLine(longBanner).length());
        assertTrue(TerminalText.singleLine(longBanner).endsWith("..."));
        assertEquals(20, TerminalText.singleLine(longBanner, 20).length());
    }

    @Test
    void preservesNpsOwnStylingButNotRemoteEscapes() {
        Ansi ansi = new Ansi(true);
        String styled = ansi.green(TerminalText.singleLine(ESC + "[2Jopen"));
        assertTrue(styled.startsWith(ESC + "[32m"), "NPS colour must be preserved");
        assertFalse(styled.contains(ESC + "[2J"), "remote clear-screen must be removed");
    }

    private static PrintStream capture(ByteArrayOutputStream buffer) {
        return new PrintStream(buffer, true, StandardCharsets.UTF_8);
    }

    private static ScanResult hostileResult() throws Exception {
        Target target = Target.of(InetAddress.getByName("192.0.2.10"));
        ServiceInfo service = new ServiceInfo(ESC + "[31mtelnet", "E" + ESC + "[2Jvil",
                ESC + "]0;title" + BEL + "1.0", "banner\u0007", Confidence.HIGH,
                Map.of("note", ESC + "[5m"));
        return new ScanResult(target, 23, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                PortState.OPEN, service, "evidence\u0007\u001B[2J", Instant.now(), 1,
                Confidence.HIGH, null);
    }

    @Test
    void interactiveAndNonInteractiveRenderersNeverEmitRemoteEscapes() throws Exception {
        for (boolean progress : new boolean[]{false, true}) {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            TerminalListener listener = new TerminalListener(1, new Ansi(false), capture(buffer),
                    com.nps.models.ResultFilter.all(), progress, true);
            listener.onStart(ESC + "[31mtcp", "tcp");
            listener.onResult(hostileResult());
            listener.onWarning("warning " + ESC + "[2J" + BEL);
            String output = buffer.toString(StandardCharsets.UTF_8);
            assertFalse(output.contains(ESC), output);
            assertFalse(output.contains(BEL), output);
            assertTrue(output.contains("telnet"), output);
            assertTrue(output.contains("1.0"), output);
        }
    }
}
