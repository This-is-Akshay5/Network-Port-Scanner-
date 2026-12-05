package com.nps.discovery;

import com.nps.scanner.ScanControl;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Multicast discovery has its own bounded operation budget and visible counts. */
class MulticastBudgetTest {

    @Test
    void groupRequestsAreBoundedAndDroppedRequestsAreCounted() {
        MulticastBudget budget = new MulticastBudget(2);
        assertTrue(budget.tryRequest());
        assertTrue(budget.tryRequest());
        assertFalse(budget.tryRequest(), "no group may be queried beyond the request bound");
        assertEquals(2, budget.requestsSent());
        assertEquals(1, budget.droppedRequests());
        assertEquals(2L + MulticastBudget.MAX_RESPONSES, budget.plannedOperations());
        assertEquals(2L, budget.actualOperations(), "only sent requests are actual operations");
    }

    @Test
    void repliesAreBoundedByCountIndependentlyOfBytes() {
        MulticastBudget budget = new MulticastBudget(1);
        assertTrue(budget.tryRequest());
        int accepted = 0;
        for (int i = 0; i < MulticastBudget.MAX_RESPONSES + 7; i++) {
            if (budget.tryAccept(1)) {
                accepted++;
            }
        }
        assertEquals(MulticastBudget.MAX_RESPONSES, accepted);
        assertEquals(7, budget.droppedByCount());
        assertEquals(0, budget.droppedBySize(), "the byte bound was not the limiting bound");
        assertEquals(MulticastBudget.MAX_RESPONSES, budget.responsesAccepted());
        assertEquals(accepted, budget.acceptedBytes(), "one byte per accepted reply");
    }

    @Test
    void repliesAreBoundedByTotalBytesIndependentlyOfCount() {
        MulticastBudget budget = new MulticastBudget(1);
        assertTrue(budget.tryRequest());
        long oneMegabyte = 1024L * 1024L;
        long fits = MulticastBudget.MAX_RESPONSE_BYTES / oneMegabyte;
        for (int i = 0; i < fits; i++) {
            assertTrue(budget.tryAccept((int) oneMegabyte));
        }
        assertFalse(budget.tryAccept((int) oneMegabyte),
                "the total byte bound must reject the reply that would exceed it");
        assertEquals(1, budget.droppedBySize());
        assertEquals(0, budget.droppedByCount());
        assertEquals(fits, budget.responsesAccepted());
        assertTrue(budget.responsesAccepted() < MulticastBudget.MAX_RESPONSES,
                "the byte bound must be independent of the count bound");
    }

    @Test
    void emptyOrInvalidRepliesAreRejectedByTheSizeBound() {
        MulticastBudget budget = new MulticastBudget(1);
        assertFalse(budget.tryAccept(0));
        assertFalse(budget.tryAccept(-1));
        assertEquals(0, budget.responsesAccepted());
        assertEquals(2, budget.droppedBySize());
    }

    @Test
    void terminalControlSkipsMulticastWithoutTouchingAnInterface() {
        ScanControl cancelled = new ScanControl();
        cancelled.cancel();
        MulticastDiscovery.Outcome outcome = new MulticastDiscovery()
                .discoverOutcome(MulticastDiscovery.Protocol.MDNS, null, 500, cancelled);

        assertEquals(List.of(), outcome.responses());
        assertEquals(0L, outcome.actualOperations(), "a terminal scan must not send or read");
        assertEquals(0L, outcome.requestsSent());
        assertTrue(outcome.limitations().stream().anyMatch(l -> l.contains("not run")),
                outcome.limitations().toString());
    }
}
