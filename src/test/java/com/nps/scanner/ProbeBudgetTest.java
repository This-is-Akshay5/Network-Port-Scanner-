package com.nps.scanner;

import com.nps.exceptions.UsageException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProbeBudgetTest {

    @Test
    void aPlanInsideTheBudgetHasNoWarning() {
        assertEquals("", ProbeBudget.check(1_000, 500_000, false));
        assertEquals(ProbeBudget.DEFAULT_MAX_PROBES, 500_000L);
    }

    @Test
    void aPlanAboveTheBudgetIsRefusedNotTruncated() {
        UsageException error = assertThrows(UsageException.class,
                () -> ProbeBudget.check(2_000_000, 500_000, false));
        assertTrue(error.getMessage().contains("2000000"), error.getMessage());
        assertTrue(error.getMessage().contains("500000"), error.getMessage());
        assertTrue(error.getMessage().contains("--allow-large-scan"), error.getMessage());
        assertTrue(error.getMessage().contains("never truncated"), error.getMessage());
    }

    @Test
    void anAuthorisedLargeScanWarnsAndContinues() {
        String warning = ProbeBudget.check(2_000_000, 500_000, true);
        assertTrue(warning.contains("deliberately"), warning);
        assertTrue(warning.contains("2000000"), warning);
    }

    @Test
    void plannedCountsSaturateInsteadOfOverflowing() {
        assertEquals(Long.MAX_VALUE, ProbeBudget.planned(Long.MAX_VALUE, 2));
        assertEquals(65_536L * 1_000L, ProbeBudget.planned(65_536, 1_000));
    }
}