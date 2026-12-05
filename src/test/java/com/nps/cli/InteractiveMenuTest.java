package com.nps.cli;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Deterministic interactive-menu verification: the menu's own navigation,
 * validation, cancellation and dispatch are driven by a scripted input source
 * instead of a real terminal. A real terminal session is exercised separately.
 */
class InteractiveMenuTest {

    private static final Object INTERRUPT = new Object();

    private final List<String[]> dispatched = new ArrayList<>();
    private final ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
    private final ByteArrayOutputStream errBytes = new ByteArrayOutputStream();
    private final PrintStream out = new PrintStream(outBytes, true, StandardCharsets.UTF_8);
    private final PrintStream err = new PrintStream(errBytes, true, StandardCharsets.UTF_8);
    private final ScriptedInput input = new ScriptedInput();

    private int run() {
        return run(argv -> 0);
    }

    private int run(Function<String[], Integer> dispatcher) {
        InteractiveMenu menu = new InteractiveMenu(new Ansi(false), out, err, argv -> {
            dispatched.add(argv);
            return dispatcher.apply(argv);
        });
        return menu.run(input);
    }

    private String stdout() {
        return outBytes.toString(StandardCharsets.UTF_8);
    }

    private String stderr() {
        return errBytes.toString(StandardCharsets.UTF_8);
    }

    private void expect(int index, String... argv) {
        assertTrue(index < dispatched.size(), "missing dispatch #" + index);
        assertArrayEquals(argv, dispatched.get(index),
                "dispatch #" + index + ": " + String.join(" ", dispatched.get(index)));
    }

    private static int occurrences(String text, String needle) {
        int count = 0;
        for (int index = text.indexOf(needle); index >= 0; index = text.indexOf(needle, index + 1)) {
            count++;
        }
        return count;
    }

    @Test
    void everySelectionDispatchesTheSameCommandAsTheCli() {
        input.lines(
                "1", "",
                "2", "192.0.2.10", "22,80-82",
                "3", "192.0.2.10", "",
                "4", "192.0.2.10", "443", "FIN",
                "5", "192.0.2.0/30",
                "6", "192.0.2.10", "",
                "7", "192.0.2.10", "",
                "8",
                "9", "1", "2",
                "10", "3", "xml", "out.xml",
                "11",
                "12", "",
                "13", "veth-probe",
                "0");

        assertEquals(0, run());
        assertEquals(13, dispatched.size(), "every menu entry must dispatch exactly once");
        expect(0, "scan", "--target", "127.0.0.1", "--ports", "common",
                "--scan-type", "tcp-connect");
        expect(1, "scan", "--target", "192.0.2.10", "--ports", "22,80-82",
                "--scan-type", "tcp-connect");
        expect(2, "scan", "--target", "192.0.2.10", "--ports", "53,67,68,69,123,161,500,1900,5353",
                "--scan-type", "udp");
        expect(3, "scan", "--target", "192.0.2.10", "--ports", "443", "--scan-type", "fin");
        expect(4, "scan", "--target", "192.0.2.0/30", "--discover");
        expect(5, "scan", "--target", "192.0.2.10", "--ports", "common",
                "--service-detection", "--banner-grab");
        expect(6, "scan", "--target", "192.0.2.10", "--ports", "common",
                "--service-detection", "--banner-grab", "--verbose");
        expect(7, "history");
        expect(8, "compare", "--first", "1", "--second", "2");
        expect(9, "export", "--scan-id", "3", "--format", "xml", "--output", "out.xml");
        expect(10, "config");
        expect(11, "scan", "--discover", "--multicast", "mdns");
        expect(12, "scan", "--discover", "--multicast", "ssdp", "--interface", "veth-probe");
    }

    @Test
    void blankAnswersUseTheDocumentedDefaults() {
        input.lines("2", "", "", "0");
        assertEquals(0, run());
        expect(0, "scan", "--target", "127.0.0.1", "--ports", "common",
                "--scan-type", "tcp-connect");
        assertTrue(input.prompts.contains("Target [127.0.0.1]: "), input.prompts.toString());
        assertTrue(input.prompts.contains("Ports [common]: "), input.prompts.toString());
    }

    @Test
    void invalidTechniqueIsRejectedWithoutDispatchingAScan() {
        input.lines("4", "127.0.0.1", "443", "icmp", "0");
        assertEquals(0, run());
        assertTrue(dispatched.isEmpty());
        assertTrue(stderr().contains("technique must be syn, ack, fin, null or xmas"), stderr());
        assertEquals(2, occurrences(stdout(), "NPS - NETWORK PORT SCANNER"),
                "the menu must be shown again after the error");
    }

    @Test
    void unknownSelectionIsReportedAndTheMenuStaysUsable() {
        input.lines("99", "8", "0");
        assertEquals(0, run());
        assertTrue(stderr().contains("unknown selection: 99"), stderr());
        expect(0, "history");
    }

    @Test
    void dispatcherFailuresAreReportedAndTheMenuContinues() {
        input.lines("2", "127.0.0.1", "22-1", "8", "0");
        assertEquals(0, run((argv) -> {
            if ("scan".equals(argv[0])) {
                throw new IllegalArgumentException("invalid port range: 22-1");
            }
            return 0;
        }));
        assertTrue(stderr().contains("error: invalid port range: 22-1"), stderr());
        expect(0, "scan", "--target", "127.0.0.1", "--ports", "22-1",
                "--scan-type", "tcp-connect");
        expect(1, "history");
    }

    @Test
    void nonZeroExitCodesAreShownWithoutLeavingTheMenu() {
        input.lines("8", "0");
        assertEquals(0, run(argv -> 3));
        assertTrue(stdout().contains("exit code 3"), stdout());
        assertEquals(2, occurrences(stdout(), "NPS - NETWORK PORT SCANNER"));
    }

    @Test
    void blankLineAtTheMainPromptIsIgnored() {
        input.lines("", "   ", "0");
        assertEquals(0, run());
        assertTrue(dispatched.isEmpty());
    }

    @Test
    void endOfInputExitsCleanly() {
        input.lines();
        assertEquals(0, run());
        assertTrue(dispatched.isEmpty());
        assertFalse(stdout().contains("cancelled"));
    }

    @Test
    void endOfInputDuringAPromptExitsWithoutDispatching() {
        input.lines("2");
        assertEquals(0, run());
        assertTrue(dispatched.isEmpty());
    }

    @Test
    void interruptAtTheMainPromptPrintsAClearCancellationAndExits() {
        input.interrupt();
        assertEquals(0, run());
        assertTrue(stdout().contains("cancelled"), stdout());
        assertTrue(dispatched.isEmpty());
    }

    @Test
    void interruptDuringAPromptExitsWithoutDispatching() {
        input.lines("3", "127.0.0.1").interrupt();
        assertEquals(0, run());
        assertTrue(dispatched.isEmpty());
    }

    @Test
    void blankExportTargetAndMissingScanIdExitInsteadOfDispatching() {
        input.lines("10", "", "", "0");
        assertEquals(0, run());
        assertTrue(dispatched.isEmpty(), "no export command must be dispatched");
    }

    @Test
    void menuIsPlainTextWhenColourIsDisabled() {
        input.lines("0");
        assertEquals(0, run());
        assertFalse(stdout().contains("\u001B"), "ANSI escape must not be emitted with colours off");
        assertTrue(stdout().contains("12. mDNS Discovery"), stdout());
        assertTrue(stdout().contains("13. SSDP Discovery"), stdout());
    }

    /** Scripted input with explicit interrupt/EOF markers. */
    private static final class ScriptedInput implements InteractiveMenu.MenuInput {

        private final Deque<Object> entries = new ArrayDeque<>();
        private final List<String> prompts = new ArrayList<>();

        ScriptedInput lines(String... values) {
            entries.addAll(Arrays.asList(values));
            return this;
        }

        ScriptedInput interrupt() {
            entries.add(INTERRUPT);
            return this;
        }

        @Override
        public String readLine(String prompt) throws InteractiveMenu.MenuInputException {
            prompts.add(prompt);
            Object next = entries.poll();
            if (next == null) {
                throw new InteractiveMenu.MenuInputException(
                        InteractiveMenu.MenuInputException.Kind.END_OF_INPUT);
            }
            if (next == INTERRUPT) {
                throw new InteractiveMenu.MenuInputException(
                        InteractiveMenu.MenuInputException.Kind.INTERRUPTED);
            }
            return (String) next;
        }
    }
}
