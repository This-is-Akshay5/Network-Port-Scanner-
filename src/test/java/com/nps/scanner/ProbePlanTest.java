package com.nps.scanner;

import com.nps.exceptions.UsageException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The budget is a transparent plan, not a guessed packet total. */
class ProbePlanTest {

    @Test
    void planSeparatesPortChecksFromNetworkOperations() {
        ProbeBudget.Plan plan = ProbeBudget.plan(2, 100, 2, true);
        assertEquals(200, plan.portChecks());
        assertEquals(600, plan.transportAttempts(), "retries are bounded transport attempts");
        assertEquals(200, plan.serviceDetectionOperations());
        assertEquals(600, plan.tlsInspectionOperations(),
                "HTTPS detection performs the primary and two legacy TLS handshakes");
        assertEquals(1_400, plan.networkOperations());
        String description = ProbeBudget.describe(plan, "tcp-connect");
        assertTrue(description.contains("maximum transport attempts: 600"), description);
        assertTrue(description.contains("maximum network operations: 1400"), description);
    }

    @Test
    void saturatingArithmeticNeverOverflows() {
        assertEquals(Long.MAX_VALUE, ProbeBudget.saturatingMultiply(Long.MAX_VALUE / 2, 3));
        assertEquals(Long.MAX_VALUE, ProbeBudget.saturatingAdd(Long.MAX_VALUE, 1));
        assertEquals(0, ProbeBudget.saturatingMultiply(0, Long.MAX_VALUE));
        assertEquals(Long.MAX_VALUE, ProbeBudget.planned(Long.MAX_VALUE / 2, 3));
        assertEquals(0, ProbeBudget.plan(0, 1000, 3, true).portChecks());
    }

    @Test
    void budgetRefusesWithoutOverrideAndWarnsWithIt() {
        ProbeBudget.Plan plan = ProbeBudget.plan(4000, 1000, 0, true);
        UsageException error = assertThrows(UsageException.class,
                () -> ProbeBudget.check(plan, 500_000, false));
        assertTrue(error.getMessage().contains("never truncated"), error.getMessage());
        String warning = ProbeBudget.check(plan, 500_000, true);
        assertTrue(warning.contains("exceeded deliberately"), warning);
    }

    @Test
    void derivedNetworkOperationCeilingIsEnforcedSeparately() {
        ProbeBudget.Plan plan = ProbeBudget.plan(500, 1_000, 9, true);
        assertTrue(plan.portChecks() <= 500_000, "port checks fit the visible budget");
        assertTrue(plan.networkOperations() > ProbeBudget.MAX_NETWORK_OPERATIONS,
                "the derived operations exceed their own ceiling: " + plan);
        UsageException error = assertThrows(UsageException.class,
                () -> ProbeBudget.check(plan, 500_000, false));
        assertTrue(error.getMessage().contains("network-operation ceiling"), error.getMessage());
        assertTrue(ProbeBudget.check(plan, 500_000, true).contains("network-operation ceiling"));
    }
}
