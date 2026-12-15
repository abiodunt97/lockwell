package dev.lockwell.worker;

import org.slf4j.Logger;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

/**
 * What the worker sets for its own process before the first request. It keeps passwords and keys
 * out of crash dumps (threat model T7), as the controller's
 * {@code hardening.rs} does for itself. Not all of what the controller sets carries over to the
 * worker it starts:
 *
 * <ul>
 * <li>Linux: not dumpable ({@code PR_SET_DUMPABLE} 0). The flag goes back to 1 when a program
 * starts (exec), so the worker sets it itself. A {@code core_pattern} that pipes to a crash
 * collector such as apport or systemd-coredump ignores the core size limit, and only this keeps
 * the worker's memory out of it. It also keeps other processes of the same user from attaching
 * to the worker or reading its memory.</li>
 * <li>macOS and Linux: no core file ({@code RLIMIT_CORE} 0, also the hard limit). The controller's
 * limit is inherited, so this only matters for a worker started some other way.</li>
 * </ul>
 *
 * <p>Windows has nothing as cheap to add: the controller's error mode, which keeps Windows Error
 * Reporting from collecting a dump, is inherited. There the worker asks to be ended late at
 * shutdown instead ({@link #endAfterTheController}). A step that fails is logged and the worker
 * goes on: it works without it.
 */
final class Hardening {

    /** {@code RLIMIT_CORE}, 4 on Linux and macOS. */
    private static final int RLIMIT_CORE = 4;
    /** {@code PR_SET_DUMPABLE}, Linux. */
    private static final int PR_SET_DUMPABLE = 4;
    /** {@code PR_GET_DUMPABLE}, Linux. */
    static final int PR_GET_DUMPABLE = 3;
    /**
     * When Windows ends the worker at shutdown or sign-out: higher levels go first. Programs have
     * 0x280 unless they ask for another level, and the controller asks for 0x200.
     */
    static final int SHUTDOWN_LEVEL = 0x180;

    private Hardening() {
    }

    /** Turns off what can write this process's memory to disk, as far as this platform lets it. */
    static void keepSecretsOutOfDumps(Logger log) {
        MountProviders.Os os = MountProviders.Os.current();
        if (os != MountProviders.Os.LINUX && os != MountProviders.Os.MAC) {
            return;
        }
        try {
            if (setrlimitCoreToZero() != 0) {
                log.warn("Core files couldn't be turned off");
            }
        } catch (Throwable e) {
            log.warn("Core files couldn't be turned off ({})", e.getClass().getSimpleName());
        }
        if (os == MountProviders.Os.LINUX) {
            try {
                if (prctl(PR_SET_DUMPABLE, 0) != 0) {
                    log.warn("The worker couldn't be made non-dumpable");
                }
            } catch (Throwable e) {
                log.warn("The worker couldn't be made non-dumpable ({})", e.getClass().getSimpleName());
            }
        }
    }

    /**
     * Windows: asks to be ended after the programs that use the drive and after the controller
     * ({@link #SHUTDOWN_LEVEL}). The drive ends with this process, so at shutdown the programs can
     * save to it and the controller can lock it first.
     */
    static void endAfterTheController(Logger log) {
        if (MountProviders.Os.current() != MountProviders.Os.WINDOWS) {
            return;
        }
        try {
            if (setProcessShutdownLevel(SHUTDOWN_LEVEL) == 0) {
                log.warn("The worker's place in the shutdown order couldn't be set");
            }
        } catch (Throwable e) {
            log.warn("The worker's place in the shutdown order couldn't be set ({})", e.getClass().getSimpleName());
        }
    }

    /** Windows {@code SetProcessShutdownParameters(level, 0)}: 0 when it failed. */
    @SuppressWarnings("restricted")
    private static int setProcessShutdownLevel(int level) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            // A known DLL: Windows loads it from System32 whatever the search path.
            MethodHandle set = Linker.nativeLinker().downcallHandle(
                    SymbolLookup.libraryLookup("kernel32", arena).findOrThrow("SetProcessShutdownParameters"),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
            return (int) set.invokeExact(level, 0);
        }
    }

    /** Windows {@code GetProcessShutdownParameters}: the level. For tests. */
    @SuppressWarnings("restricted")
    static int processShutdownLevel() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MethodHandle get = Linker.nativeLinker().downcallHandle(
                    SymbolLookup.libraryLookup("kernel32", arena).findOrThrow("GetProcessShutdownParameters"),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            MemorySegment level = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment flags = arena.allocate(ValueLayout.JAVA_INT);
            if ((int) get.invokeExact(level, flags) == 0) {
                throw new IllegalStateException("GetProcessShutdownParameters failed");
            }
            return level.get(ValueLayout.JAVA_INT, 0);
        }
    }

    /** {@code setrlimit(RLIMIT_CORE, {0, 0})}: 0, or -1 when it failed. */
    @SuppressWarnings("restricted")
    private static int setrlimitCoreToZero() throws Throwable {
        Linker linker = Linker.nativeLinker();
        MethodHandle setrlimit = linker.downcallHandle(linker.defaultLookup().findOrThrow("setrlimit"),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        try (Arena arena = Arena.ofConfined()) {
            // struct rlimit is 2 64-bit counts on both: the current and the hard limit. Zeroed.
            MemorySegment none = arena.allocate(ValueLayout.JAVA_LONG, 2);
            return (int) setrlimit.invokeExact(RLIMIT_CORE, none);
        }
    }

    /** Linux {@code prctl(option, arg, 0, 0, 0)}: its result, -1 when it failed. */
    @SuppressWarnings("restricted")
    static int prctl(int option, long arg) throws Throwable {
        Linker linker = Linker.nativeLinker();
        // prctl is variadic. The kernel reads every argument as an unsigned long.
        MethodHandle prctl = linker.downcallHandle(linker.defaultLookup().findOrThrow("prctl"),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                        ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG),
                Linker.Option.firstVariadicArg(1));
        return (int) prctl.invokeExact(option, arg, 0L, 0L, 0L);
    }

    /** {@code getrlimit(RLIMIT_CORE)} as {current, hard}. For tests. */
    @SuppressWarnings("restricted")
    static long[] coreLimit() throws Throwable {
        Linker linker = Linker.nativeLinker();
        MethodHandle getrlimit = linker.downcallHandle(linker.defaultLookup().findOrThrow("getrlimit"),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment limit = arena.allocate(ValueLayout.JAVA_LONG, 2);
            if ((int) getrlimit.invokeExact(RLIMIT_CORE, limit) != 0) {
                throw new IllegalStateException("getrlimit failed");
            }
            return new long[]{limit.getAtIndex(ValueLayout.JAVA_LONG, 0), limit.getAtIndex(ValueLayout.JAVA_LONG, 1)};
        }
    }
}
