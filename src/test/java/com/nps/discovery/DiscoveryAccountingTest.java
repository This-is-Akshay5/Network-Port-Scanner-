package com.nps.discovery;

import com.nps.models.DiscoveryMode;
import com.nps.models.Target;
import com.nps.scanner.ProbeBudget;
import com.nps.scanner.ScanControl;
import com.nps.support.TestServers;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Discovery probes reserve an operation from the separate discovery budget. */
class DiscoveryAccountingTest {

    private static Target loopback() throws Exception {
        return Target.of(InetAddress.getByName("127.0.0.1"));
    }

    @Test
    void icmpDiscoveryIsChargedToTheDiscoveryBudget() throws Exception {
        ProbeBudget.RuntimeBudget budget = new ProbeBudget.RuntimeBudget(
                ProbeBudget.discoveryOperations(1, DiscoveryMode.PING));
        DiscoveryService service = new DiscoveryService(400, null);
        DiscoveryResult result = service.discover(List.of(loopback()), DiscoveryMode.PING,
                new ScanControl(), budget);

        assertTrue(result.isAlive(loopback()), "loopback must answer reachability probes");
        assertEquals(1L, budget.actualByKind().get("discovery-icmp"));
        assertEquals(ProbeBudget.discoveryOperations(1, DiscoveryMode.PING), budget.limit());
    }

    @Test
    void tcpDiscoveryIsChargedToTheDiscoveryBudget() throws Exception {
        int closed = TestServers.freeTcpPort();
        ProbeBudget.RuntimeBudget budget = new ProbeBudget.RuntimeBudget(
                ProbeBudget.discoveryOperations(1, DiscoveryMode.TCP));
        DiscoveryService service = new DiscoveryService(400, null, new int[]{closed});
        DiscoveryResult result = service.discover(List.of(loopback()), DiscoveryMode.TCP,
                new ScanControl(), budget);

        assertTrue(result.isAlive(loopback()), "a refused connection still proves the host up");
        assertEquals(1L, budget.actualByKind().get("discovery-tcp"));
        assertEquals(ProbeBudget.discoveryOperations(1, DiscoveryMode.TCP), budget.limit());
    }
}
