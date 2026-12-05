package com.nps.cli;

import com.nps.cli.commands.Filters;
import com.nps.exceptions.UsageException;
import com.nps.models.PortState;
import com.nps.models.ResultFilter;
import com.nps.models.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliArgsTest {

    @Test
    void parsesCommandAndOptions() {
        CliArgs args = CliArgs.parse(new String[]{"scan", "--target", "10.0.0.1",
                "--ports=22,80", "--service-detection", "--timeout", "500"});
        assertEquals("scan", args.command());
        assertEquals(List.of("10.0.0.1"), args.values("target"));
        assertEquals("22,80", args.value("ports").orElseThrow());
        assertTrue(args.flag("service-detection"));
        assertEquals(500, args.intValue("timeout", 0));
        assertTrue(args.has("ports"));
        assertFalse(args.has("top-ports"));
    }

    @Test
    void defaultsToInteractiveWhenNoArguments() {
        assertEquals("interactive", CliArgs.parse(new String[0]).command());
        assertEquals("interactive", CliArgs.parse(null).command());
        assertEquals("interactive", CliArgs.parse(new String[]{"--verbose"}).command());
    }

    @Test
    void rejectsUnknownCommandAndOption() {
        assertThrows(UsageException.class, () -> CliArgs.parse(new String[]{"frobnicate"}));
        assertThrows(UsageException.class, () -> CliArgs.parse(new String[]{"scan", "--bogus"}));
        assertThrows(UsageException.class, () -> CliArgs.parse(new String[]{"scan", "-t"}));
    }

    @Test
    void rejectsMissingAndInvalidValues() {
        assertThrows(UsageException.class, () -> CliArgs.parse(new String[]{"scan", "--target"}));
        assertThrows(UsageException.class,
                () -> CliArgs.parse(new String[]{"scan", "--target", "--ports"}));
        assertThrows(UsageException.class,
                () -> CliArgs.parse(new String[]{"scan", "--target="}));
        CliArgs args = CliArgs.parse(new String[]{"scan", "--target", "x", "--timeout", "abc"});
        assertThrows(UsageException.class, () -> args.intValue("timeout", 0));
        assertThrows(UsageException.class, () -> CliArgs.parse(new String[]{"scan", "--ipv4=1"}));
    }

    @Test
    void allowOnlyRejectsForeignOptionsAndPositionals() {
        CliArgs scan = CliArgs.parse(new String[]{"scan", "--target", "10.0.0.1"});
        assertThrows(UsageException.class, () -> scan.allowOnly("ports"));

        CliArgs history = CliArgs.parse(new String[]{"history", "--limit", "5"});
        history.allowOnly("limit");
        assertThrows(UsageException.class, () -> history.allowOnly("target"));

        CliArgs positional = CliArgs.parse(new String[]{"scan", "10.0.0.1"});
        assertThrows(UsageException.class, () -> positional.allowOnly("target"));
    }

    @Test
    void supportsRepeatedTargetsAndPositionalsAfterSeparator() {
        CliArgs args = CliArgs.parse(new String[]{"scan", "--target", "10.0.0.1",
                "--target", "10.0.0.2", "--", "ignored"});
        assertEquals(2, args.values("target").size());
        assertEquals(List.of("ignored"), args.positionals());
    }

    @Test
    void interactiveFactoryBuildsArguments() {
        CliArgs args = CliArgs.of("scan", java.util.Map.of("target", "127.0.0.1"));
        assertEquals("scan", args.command());
        assertEquals("127.0.0.1", args.value("target").orElseThrow());
    }

    @Test
    void helpTextDocumentsCommandsAndOptions() {
        String help = HelpText.main(new Ansi(false));
        for (String token : List.of("USAGE", "COMMANDS", "TARGETS", "PORTS", "SCANNING",
                "REPORTING", "--scan-type", "--top-ports", "--no-ping", "--service-detection",
                "nps export --scan-id", "IPv6", "Nmap")) {
            assertTrue(help.contains(token), token);
        }
        assertTrue(HelpText.version().startsWith("NPS"));
        assertTrue(new Ansi(true).green("ok").contains("\u001B[32m"));
    }

    @Test
    void filtersBuildFromArguments() {
        CliArgs args = CliArgs.parse(new String[]{"export", "--scan-id", "1", "--format", "json",
                "--open-only", "--state", "open,closed", "--service", "http,ssh",
                "--severity", "high", "--host", "192.168", "--port-range", "1-1024"});
        ResultFilter filter = Filters.fromArgs(args);
        assertEquals(2, filter.states().size());
        assertTrue(filter.openOnly());
        assertEquals(Severity.HIGH, filter.minSeverity());
        assertEquals("192.168", filter.hostPattern());
        assertEquals(1, filter.minPort());
        assertEquals(1024, filter.maxPort());
        assertFalse(filter.isNoop());

        assertThrows(UsageException.class, () -> Filters.parseStates(List.of("nonsense")));
        assertThrows(UsageException.class, () -> CliArgs.parse(new String[]{"export",
                "--severity", "Severe"}).intValue("severity", 0));
    }

    @Test
    void mandatoryPortsAndSeverityParse() {
        assertEquals(PortState.OPEN, PortState.parse("open"));
        assertEquals(PortState.OPEN_OR_FILTERED, PortState.parse("open|filtered"));
        assertEquals(PortState.FILTERED_OR_UNKNOWN, PortState.parse("filtered-unknown"));
        assertThrows(IllegalArgumentException.class, () -> PortState.parse("listening"));
        assertEquals(Severity.CRITICAL, Severity.parse("CRITICAL"));
        assertThrows(IllegalArgumentException.class, () -> Severity.parse("urgent"));
    }
}
