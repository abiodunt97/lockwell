package dev.lockwell.worker;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.slf4j.LoggerFactory;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The worker keeps its memory out of crash dumps itself (threat model T7): Linux resets the
 * dumpable flag when the controller starts it, so the controller's own setting doesn't reach it.
 */
class HardeningTest {

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void noCoreFileCanBeWrittenAfterwards() throws Throwable {
        Hardening.keepSecretsOutOfDumps(LoggerFactory.getLogger(HardeningTest.class));
        assertArrayEquals(new long[]{0, 0}, Hardening.coreLimit(), "the limit is 0 and can't be raised again");
        // Calling it again is harmless.
        Hardening.keepSecretsOutOfDumps(LoggerFactory.getLogger(HardeningTest.class));
    }

    /** At shutdown Windows ends programs first (0x280), then the controller (0x200), then the worker and its drive. */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void windowsEndsTheWorkerAfterTheController() throws Throwable {
        Hardening.endAfterTheController(LoggerFactory.getLogger(HardeningTest.class));
        assertEquals(0x180, Hardening.processShutdownLevel());
    }

    /** A crash collector behind a pipe in {@code core_pattern} ignores the core limit, so the worker isn't dumpable either. */
    @Test
    @EnabledOnOs(OS.LINUX)
    void theWorkerIsntDumpableOnLinux() throws Throwable {
        Hardening.keepSecretsOutOfDumps(LoggerFactory.getLogger(HardeningTest.class));
        assertEquals(0, Hardening.prctl(Hardening.PR_GET_DUMPABLE, 0));
    }
}
