package com.nps.cli;

import com.nps.exceptions.UsageException;
import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Command and option normalization must not depend on the default locale. Under
 * a Turkish locale the ASCII letters I and i do not case-fold together, so a
 * default-locale normalization would reject valid commands and options.
 */
class LocaleIndependenceTest {

    @Test
    void commandsAndOptionsAreNormalizedWithTheRootLocale() {
        Locale previous = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            CliArgs args = CliArgs.parse(new String[]{"SCAN", "--TARGET", "192.0.2.1",
                    "--MAX-PROBES", "100"});
            assertEquals("scan", args.command());
            assertEquals("192.0.2.1", args.value("target").orElseThrow());
            assertEquals(100, args.intValue("max-probes", 0));
            assertTrue(args.has("target"));
        } finally {
            Locale.setDefault(previous);
        }
    }

    @Test
    void interfaceOptionIsCaseInsensitiveUnderAnyLocale() {
        Locale previous = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            CliArgs args = CliArgs.parse(new String[]{"scan", "--INTERFACE", "en0"});
            assertEquals("en0", args.value("interface").orElseThrow());
        } finally {
            Locale.setDefault(previous);
        }
    }

    @Test
    void nonAsciiDigitsAreRejectedInNumericOptions() {
        CliArgs args = CliArgs.parse(new String[]{"scan", "--threads", "\u0661\u0660"});
        assertThrows(UsageException.class, () -> args.intValue("threads", 100));
        CliArgs duration = CliArgs.parse(new String[]{"scan", "--max-probes", "\u0661"});
        assertThrows(UsageException.class, () -> duration.longValue("max-probes", 1L));
    }

    @Test
    void asciiIntegersAreAcceptedAndValidated() {
        CliArgs args = CliArgs.parse(new String[]{"scan", "--threads", "12"});
        assertEquals(12, args.intValue("threads", 100));
        assertEquals(7L, args.longValue("max-probes", 7L));
    }
}
