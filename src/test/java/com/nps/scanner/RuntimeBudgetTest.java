package com.nps.scanner;

import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuntimeBudgetTest {

    @Test
    void concurrentAcquisitionNeverExceedsTheLimitOrOverflows() throws Exception {
        ProbeBudget.RuntimeBudget budget = new ProbeBudget.RuntimeBudget(1_000);
        AtomicInteger granted = new AtomicInteger();
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(8);
        for (int t = 0; t < 8; t++) {
            new Thread(() -> {
                try {
                    start.await();
                    for (int i = 0; i < 500; i++) {
                        if (budget.tryAcquire("test")) {
                            granted.incrementAndGet();
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            }).start();
        }
        start.countDown();
        done.await();
        assertEquals(1_000, granted.get());
        assertEquals(1_000, budget.acquired());
        assertEquals(3_000, budget.denied());
        assertTrue(budget.exhausted());
        assertFalse(budget.tryAcquire("test"));
        assertEquals(1_000, budget.actualByKind().get("test"));
    }

    @Test
    void discoveryOperationsArePlannedForEveryMode() {
        com.nps.models.DiscoveryMode ping = com.nps.models.DiscoveryMode.PING;
        com.nps.models.DiscoveryMode tcp = com.nps.models.DiscoveryMode.TCP;
        com.nps.models.DiscoveryMode arp = com.nps.models.DiscoveryMode.ARP;
        com.nps.models.DiscoveryMode none = com.nps.models.DiscoveryMode.NONE;
        assertEquals(80, ProbeBudget.discoveryOperations(10, ping),
                "PING plans one ICMP probe plus seven TCP probes per target");
        assertEquals(70, ProbeBudget.discoveryOperations(10, tcp));
        assertEquals(10, ProbeBudget.discoveryOperations(10, arp));
        assertEquals(0, ProbeBudget.discoveryOperations(10, none));
        assertEquals(0, ProbeBudget.discoveryOperations(0, ping));
        assertEquals(Long.MAX_VALUE,
                ProbeBudget.discoveryOperations(Long.MAX_VALUE / 2, tcp),
                "discovery planning must saturate, never overflow");
    }

    @Test
    void httpsDetectionPlansThePrimaryAndLegacyTlsOperations() {
        ProbeBudget.Plan plan = ProbeBudget.plan(1, 1, 0, true);
        assertEquals(1, plan.portChecks());
        assertEquals(1, plan.transportAttempts());
        assertEquals(1, plan.serviceDetectionOperations());
        assertEquals(3, plan.tlsInspectionOperations());
        assertEquals(5, plan.networkOperations());
    }
}
