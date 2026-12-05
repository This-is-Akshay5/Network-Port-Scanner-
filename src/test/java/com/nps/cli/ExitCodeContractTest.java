package com.nps.cli;

import com.nps.exceptions.CapabilityException;
import com.nps.exceptions.NpsException;
import com.nps.exceptions.UsageException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** The exit codes documented in HelpText, the README and docs/USAGE.md. */
class ExitCodeContractTest {

    @Test
    void usageErrorsExitTwo() {
        assertEquals(2, new UsageException("bad option").exitCode());
    }

    @Test
    void runtimeFailuresExitOne() {
        assertEquals(1, new NpsException("disk full").exitCode());
    }

    @Test
    void rawCapabilityProblemsExitThree() {
        assertEquals(3, new CapabilityException("no capture", "install libpcap").exitCode());
    }
}
