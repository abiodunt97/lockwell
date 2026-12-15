package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FuseNioAdapter;
import org.cryptomator.integrations.mount.Mount;
import org.cryptomator.integrations.mount.Mountpoint;
import org.cryptomator.integrations.mount.UnmountFailedException;
import org.cryptomator.jfuse.api.Fuse;
import org.cryptomator.jfuse.api.FuseMount;
import org.cryptomator.jfuse.api.FuseOperations;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Constructor;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * How {@code unmount} waits for open files and classifies a failed graceful unmount (protocol
 * section 4.11). Runs on every platform with a stand-in mount, so the Linux and macOS cases are
 * tested on Windows too.
 */
class MountUnmountTest {

    @TempDir
    Path tmp;

    /**
     * Shaped like fuse-nio-adapter 7.1.0 {@code ProcessHelper.CommandFailedException}: the message
     * only says that the command failed, and the reason is in a private {@code stderr} field.
     */
    private static final class CommandFailed extends Exception {
        private final String stderr;

        CommandFailed(String message, String stderr) {
            super(message);
            this.stderr = stderr;
        }
    }

    private static final class FailingMount implements Mount {
        private final UnmountFailedException failure;
        int unmountCalls;
        int closeCalls;

        FailingMount(UnmountFailedException failure) {
            this.failure = failure;
        }

        @Override
        public Mountpoint getMountpoint() {
            return Mountpoint.forPath(Path.of("unused"));
        }

        @Override
        public void unmount() throws UnmountFailedException {
            unmountCalls++;
            throw failure;
        }

        @Override
        public void close() {
            closeCalls++;
        }
    }

    /** A mount whose graceful unmount answers "Filesystem in use" (like WinFsp) a set number of times, then succeeds. */
    private static final class BusyThenFreeMount implements Mount {
        private final AtomicInteger busyAnswers;
        final AtomicInteger unmountCalls = new AtomicInteger();
        int closeCalls;

        BusyThenFreeMount(int busyAnswers) {
            this.busyAnswers = new AtomicInteger(busyAnswers);
        }

        @Override
        public Mountpoint getMountpoint() {
            return Mountpoint.forPath(Path.of("unused"));
        }

        @Override
        public void unmount() throws UnmountFailedException {
            unmountCalls.incrementAndGet();
            if (busyAnswers.getAndUpdate(n -> n > 0 ? n - 1 : 0) > 0) {
                throw new UnmountFailedException("Filesystem in use");
            }
        }

        @Override
        public void close() {
            closeCalls++;
        }
    }

    private Session session(Mount mount, OpenHandles handles) {
        Session session = new Session("0123456789abcdef0123456789abcdef", null, tmp, "b5d77645-c6e4-4b1a-9b75-292837438940", null, null);
        session.mount = mount;
        session.mountPoint = tmp;
        session.provider = "WinFsp";
        session.openHandles = handles;
        return session;
    }

    private static long millisSince(long startNanos) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
    }

    /** One unmount without any wait, so a busy answer isn't retried. */
    private MountOps.UnmountStatus unmountWith(UnmountFailedException failure) {
        FailingMount mount = new FailingMount(failure);
        Session session = session(mount, new OpenHandles());
        MountOps.UnmountStatus status = MountOps.unmount(session, 0);
        assertSame(mount, session.mount, "a failed graceful unmount leaves the mount in place");
        assertEquals(1, mount.unmountCalls);
        assertEquals(0, mount.closeCalls, "close() is never called after a failed graceful unmount");
        return status;
    }

    @Test
    void theStandardWaitIsThreeSeconds() {
        assertEquals(3_000, MountOps.OPEN_HANDLE_WAIT_MILLIS);
    }

    @Test
    void anOpenFileGivesOpenHandlesAfterTheWaitAndTheProviderIsNeverAsked() {
        OpenHandles handles = new OpenHandles();
        handles.open();
        BusyThenFreeMount mount = new BusyThenFreeMount(0);
        Session session = session(mount, handles);
        long started = System.nanoTime();
        assertEquals(MountOps.UnmountStatus.OPEN_HANDLES, MountOps.unmount(session, 400));
        assertTrue(millisSince(started) >= 380, "waits for the file to close first");
        assertEquals(0, mount.unmountCalls.get(), "a mount with an open file is never unmounted");
        assertEquals(0, mount.closeCalls);
        assertSame(mount, session.mount);
        assertSame(handles, session.openHandles);
    }

    @Test
    void aHandleClosedDuringTheWaitGivesClean() throws Exception {
        OpenHandles handles = new OpenHandles();
        OpenHandles.Ticket ticket = handles.open();
        BusyThenFreeMount mount = new BusyThenFreeMount(0);
        Session session = session(mount, handles);
        Thread closer = new Thread(() -> {
            try {
                Thread.sleep(150);
            } catch (InterruptedException ignored) {
                // Release anyway.
            }
            ticket.release();
        });
        long started = System.nanoTime();
        closer.start();
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(session, 10_000));
        closer.join();
        long waited = millisSince(started);
        assertTrue(waited >= 100 && waited < 5_000, "returns soon after the last close, waited " + waited + " ms");
        assertEquals(1, mount.unmountCalls.get());
        assertEquals(1, mount.closeCalls);
        assertNull(session.mount);
        assertNull(session.mountPoint);
        assertNull(session.openHandles);
    }

    @Test
    void aBusyProviderIsAskedAgainWithinTheWait() {
        BusyThenFreeMount mount = new BusyThenFreeMount(2);
        Session session = session(mount, new OpenHandles());
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(session, 10_000));
        assertEquals(3, mount.unmountCalls.get());
        assertEquals(1, mount.closeCalls);
        assertNull(session.mount);
    }

    @Test
    void aProviderStillBusyAfterTheWaitIsOpenHandles() {
        BusyThenFreeMount mount = new BusyThenFreeMount(Integer.MAX_VALUE);
        Session session = session(mount, new OpenHandles());
        long started = System.nanoTime();
        assertEquals(MountOps.UnmountStatus.OPEN_HANDLES, MountOps.unmount(session, 700));
        assertTrue(millisSince(started) >= 650);
        assertTrue(mount.unmountCalls.get() >= 2, "asked again while time was left");
        assertEquals(0, mount.closeCalls);
        assertSame(mount, session.mount);
    }

    @Test
    void otherFailuresAreAnsweredAtOnce() {
        FailingMount mount = new FailingMount(new UnmountFailedException(new CommandFailed(
                "`fusermount3 -u -- mnt` returned with non-zero exit code 1", "fusermount3: entry for x not owned")));
        Session session = session(mount, new OpenHandles());
        long started = System.nanoTime();
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 10_000));
        assertTrue(millisSince(started) < 2_000);
        assertEquals(1, mount.unmountCalls);
        assertSame(mount, session.mount);
    }

    @Test
    void aSessionWithoutAMountIsClean() {
        Session session = session(null, null);
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(session, 10_000));
    }

    @Test
    void linuxBusyMountIsOpenHandles() {
        UnmountFailedException e = new UnmountFailedException(new CommandFailed(
                "`fusermount3 -u -- mnt` returned with non-zero exit code 1",
                "fusermount3: failed to unmount /run/user/1000/lockwell/mnt: Device or resource busy"));
        assertEquals(MountOps.UnmountStatus.OPEN_HANDLES, unmountWith(e));
    }

    @Test
    void macBusyMountIsOpenHandles() {
        UnmountFailedException e = new UnmountFailedException(new CommandFailed(
                "`umount` returned with non-zero exit code 16",
                "umount(/Users/me/Library/Application Support/Lockwell/mounts/x): Resource busy -- try 'diskutil unmount'"));
        assertEquals(MountOps.UnmountStatus.OPEN_HANDLES, unmountWith(e));
    }

    /** Pins the upstream shape the classification relies on (fuse-nio-adapter 7.1.0). */
    @Test
    void upstreamCommandFailureCarriesReadableStderr() throws Exception {
        Class<?> type = Class.forName("org.cryptomator.frontend.fuse.mount.ProcessHelper$CommandFailedException");
        Constructor<?> constructor = type.getDeclaredConstructor(String.class, int.class, String.class, String.class);
        constructor.setAccessible(true);
        Exception failure = (Exception) constructor.newInstance("`umount`", 16, "", "umount(/x): Resource busy");
        assertEquals("umount(/x): Resource busy", MountOps.commandStderr(failure));
        assertEquals(MountOps.UnmountStatus.OPEN_HANDLES, unmountWith(new UnmountFailedException(failure)));
    }

    @Test
    void winFspInUseIsOpenHandles() {
        assertEquals(MountOps.UnmountStatus.OPEN_HANDLES, unmountWith(new UnmountFailedException("Filesystem in use")));
    }

    /** A mount whose graceful unmount works and whose release of the FUSE loop fails. */
    private static final class CloseFailsMount implements Mount {
        int closeCalls;

        @Override
        public Mountpoint getMountpoint() {
            return Mountpoint.forPath(Path.of("unused"));
        }

        @Override
        public void unmount() {
        }

        @Override
        public void close() throws UnmountFailedException {
            closeCalls++;
            throw new UnmountFailedException("the FUSE loop didn't stop in time");
        }
    }

    /**
     * Once an unmount answered uncertain with the mount gone, no later unmount of the handle may
     * answer clean: the mount is gone, so a retry would otherwise find nothing to do.
     */
    @Test
    void uncertaintyAfterTheMountIsGoneSticks() {
        CloseFailsMount mount = new CloseFailsMount();
        Session session = session(mount, new OpenHandles());
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertNull(session.mount, "the mount is gone");
        assertTrue(session.writeStateUnknown);
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 10_000));
        assertEquals(1, mount.closeCalls);
        Map<String, Object> result = MountOps.unmountResult(session, MountOps.unmount(session, 0));
        assertEquals(Map.of("status", "uncertain", "mounted", false, "failedWrites", 0L), result);
    }

    /**
     * A WinFsp mount whose FUSE loop doesn't stop in time. fuse-nio-adapter stops the loop in
     * {@code unmount} itself, and jfuse 0.8.1 lets go of everything even when that times out, so
     * the next {@code unmount} finds nothing to do and succeeds.
     */
    private static final class SlowLoopMount implements Mount {
        private boolean timedOut;
        int unmountCalls;
        int closeCalls;

        @Override
        public Mountpoint getMountpoint() {
            return Mountpoint.forPath(Path.of("unused"));
        }

        @Override
        public void unmount() throws UnmountFailedException {
            unmountForced();
        }

        @Override
        public void unmountForced() throws UnmountFailedException {
            unmountCalls++;
            if (!timedOut) {
                timedOut = true;
                throw new UnmountFailedException(new TimeoutException("fuse main loop continued run"));
            }
        }

        @Override
        public void close() {
            closeCalls++;
        }
    }

    @Test
    void anUnmountThatTimedOutNeverLooksCleanAfterwards() {
        SlowLoopMount mount = new SlowLoopMount();
        Session session = session(mount, new OpenHandles());
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertNull(session.mount, "jfuse has let go of it");
        assertEquals(1, mount.unmountCalls);
        assertEquals(1, mount.closeCalls);
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertEquals(Map.of("status", "uncertain", "mounted", false, "failedWrites", 0L),
                MountOps.unmountResult(session, MountOps.unmount(session, 0)));

        // The drive that failed its privacy check is removed by force, with the same trap.
        Session forced = session(new SlowLoopMount(), new OpenHandles());
        forced.forceUnmount = true;
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(forced, 0));
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(forced, 0));
        assertNull(forced.mount);
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(forced, 0));
    }

    /** An exception the provider doesn't announce leaves open how far it got, so the next unmount isn't clean either. */
    @Test
    void anUnexpectedFailureNeverLooksCleanAfterwards() {
        Mount mount = new Mount() {
            private boolean failed;

            @Override
            public Mountpoint getMountpoint() {
                return Mountpoint.forPath(Path.of("unused"));
            }

            @Override
            public void unmount() {
                if (!failed) {
                    failed = true;
                    throw new IllegalStateException("synthetic");
                }
            }

            @Override
            public void close() {
            }
        };
        Session session = session(mount, new OpenHandles());
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertSame(mount, session.mount);
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertNull(session.mount);
    }

    /**
     * A mount of the worker's own whose volume went away without Lockwell ({@code vanished}),
     * whose FUSE loop didn't stop in time ({@code timedOut}), or whose mount point is a plain
     * folder again already ({@code gone}), as LockwellFuseMount reports them.
     */
    private static final class EndedMount extends LockwellFuseMount {
        private final boolean vanished;
        private final boolean timedOut;
        private final boolean gone;
        int unmountCalls;

        EndedMount(boolean vanished, boolean timedOut, boolean gone) {
            super(null, null, Path.of("unused"));
            this.vanished = vanished;
            this.timedOut = timedOut;
            this.gone = gone;
        }

        @Override
        List<String> unmountCommand(String name, boolean force) {
            throw new UnsupportedOperationException();
        }

        @Override
        boolean saysNotMounted(String stderr) {
            return false;
        }

        @Override
        public void unmount() {
            unmountCalls++;
        }

        @Override
        public void close() {
        }

        @Override
        boolean writeStateUnknown() {
            return timedOut;
        }

        @Override
        boolean vanished() {
            return vanished;
        }

        @Override
        boolean stillMounted() {
            return !gone;
        }
    }

    /** A FUSE loop that didn't stop in time: the mount is gone, and that answer sticks. */
    @Test
    void aFuseLoopThatDidntStopIsUncertainForGood() {
        EndedMount mount = new EndedMount(false, true, false);
        Session session = session(mount, new OpenHandles());
        session.failedWrites.failed("/a");
        session.failedWrites.failed("/b");
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertNull(session.mount);
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertEquals(1, mount.unmountCalls, "nothing is left to unmount");
        assertEquals(Map.of("status", "uncertain", "mounted", false, "failedWrites", 2L),
                MountOps.unmountResult(session, MountOps.UnmountStatus.UNCERTAIN));
        // Read-only too: requests may still have been running.
        Session readOnly = session(new EndedMount(false, true, false), new OpenHandles());
        readOnly.mountReadOnly = true;
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(readOnly, 0));
    }

    /**
     * A volume ejected from outside Lockwell (Finder, {@code diskutil unmount},
     * {@code fusermount3 -u}) with nothing open and no failed save is clean once the volume
     * sync works, read-write or read-only.
     */
    @Test
    void anEjectedVolumeWithNothingOpenIsClean() {
        Session session = session(new EndedMount(true, false, false), new OpenHandles());
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(session, 0));
        assertNull(session.mount);
        assertFalse(session.writeStateUnknown);
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(session, 0));

        Session readOnly = session(new EndedMount(true, false, true), new OpenHandles());
        readOnly.mountReadOnly = true;
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(readOnly, 0));
    }

    /**
     * Ejected after a save failed, or while a program had a file open, a read-write volume may
     * have lost a change: uncertain, and sticky. The open file isn't waited for, because its
     * close can't reach the worker any more. A read-only volume can't have lost anything.
     */
    @Test
    void anEjectedVolumeThatMayHaveLostAChangeIsUncertain() {
        Session failed = session(new EndedMount(true, false, false), new OpenHandles());
        failed.failedWrites.failed("/a");
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(failed, 0));
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(failed, 0));

        OpenHandles held = new OpenHandles();
        held.open();
        EndedMount gone = new EndedMount(true, false, true);
        Session open = session(gone, held);
        long started = System.nanoTime();
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(open, 10_000));
        assertTrue(millisSince(started) < 2_000, "an ejected volume's open file isn't waited for");
        assertEquals(1, gone.unmountCalls);
        assertNull(open.mount);

        OpenHandles readOnlyHeld = new OpenHandles();
        readOnlyHeld.open();
        Session readOnly = session(new EndedMount(true, false, true), readOnlyHeld);
        readOnly.mountReadOnly = true;
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(readOnly, 10_000));

        // Still mounted with a file open: the usual wait and answer.
        OpenHandles busy = new OpenHandles();
        busy.open();
        Session mounted = session(new EndedMount(false, false, false), busy);
        assertEquals(MountOps.UnmountStatus.OPEN_HANDLES, MountOps.unmount(mounted, 0));
    }

    /**
     * A forced eject ({@code umount -f}, {@code diskutil unmount force}) ends the FUSE session
     * while a file is open, and fuse-nio-adapter closes it then, so by the time Lockwell unmounts
     * nothing is open any more. What was open when the session ended still counts.
     */
    @Test
    void aForcedEjectWithAFileOpenIsUncertain() {
        Session session = session(new DestroyedMount(1), new OpenHandles());
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertNull(session.mount);
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));

        Session readOnly = session(new DestroyedMount(1), new OpenHandles());
        readOnly.mountReadOnly = true;
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(readOnly, 0), "a read-only volume can't have lost anything");

        Session nothingOpen = session(new DestroyedMount(0), new OpenHandles());
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(nothingOpen, 0));
    }

    /** A volume that went away by force, with {@code open} files and folders open when its FUSE session ended. */
    private static final class DestroyedMount extends LockwellFuseMount {
        private final int open;

        DestroyedMount(int open) {
            super(null, null, Path.of("unused"));
            this.open = open;
        }

        @Override
        List<String> unmountCommand(String name, boolean force) {
            throw new UnsupportedOperationException();
        }

        @Override
        boolean saysNotMounted(String stderr) {
            return false;
        }

        @Override
        public void unmount() {
        }

        @Override
        public void close() {
        }

        @Override
        boolean vanished() {
            return true;
        }

        @Override
        boolean stillMounted() {
            return false;
        }

        @Override
        int openWhenDestroyed() {
            return open;
        }
    }

    /**
     * An unmount that ended uncertain with the mount gone sticks to the handle, also when the
     * same handle is mounted again: the new mount's unmount can't answer clean.
     */
    @Test
    void uncertaintyCarriesOverToALaterMountOfTheHandle() {
        Session session = session(new CloseFailsMount(), new OpenHandles());
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        BusyThenFreeMount again = new BusyThenFreeMount(0);
        session.mount = again;
        session.openHandles = new OpenHandles();
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        assertNull(session.mount, "the new mount is gone");
        assertEquals(1, again.closeCalls);
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(session, 0));
        // A refusal leaves the mount in place and says so, as before.
        FailingMount busy = new FailingMount(new UnmountFailedException("Filesystem in use"));
        session.mount = busy;
        assertEquals(MountOps.UnmountStatus.OPEN_HANDLES, MountOps.unmount(session, 0));
        assertSame(busy, session.mount);
    }

    /** A mount whose graceful unmount always answers busy and whose forced unmount answers {@code forced}. */
    private static final class StuckMount implements Mount {
        private final UnmountFailedException forced;
        int unmountCalls;
        int forcedCalls;
        int closeCalls;

        StuckMount(UnmountFailedException forced) {
            this.forced = forced;
        }

        @Override
        public Mountpoint getMountpoint() {
            return Mountpoint.forPath(Path.of("unused"));
        }

        @Override
        public void unmount() throws UnmountFailedException {
            unmountCalls++;
            throw new UnmountFailedException("Filesystem in use");
        }

        @Override
        public void unmountForced() throws UnmountFailedException {
            forcedCalls++;
            if (forced != null) {
                throw forced;
            }
        }

        @Override
        public void close() {
            closeCalls++;
        }
    }

    /**
     * Windows: a drive that failed the privacy check is removed by force, also while another
     * account holds a file open on it, and without the wait for open files. If even that fails,
     * it stays and every later unmount forces again.
     */
    @Test
    void aMountThatIsntPrivateIsRemovedByForce() {
        OpenHandles held = new OpenHandles();
        held.open();
        StuckMount mount = new StuckMount(null);
        Session session = session(mount, held);
        session.forceUnmount = true;
        long started = System.nanoTime();
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(session, 10_000));
        assertTrue(millisSince(started) < 2_000, "nothing is waited for");
        assertEquals(0, mount.unmountCalls, "no graceful attempt");
        assertEquals(1, mount.forcedCalls);
        assertEquals(1, mount.closeCalls);
        assertNull(session.mount);
        assertFalse(session.forceUnmount);
        assertFalse(session.writeStateUnknown);

        StuckMount refuses = new StuckMount(new UnmountFailedException("the FUSE loop didn't stop in time"));
        Session stays = session(refuses, new OpenHandles());
        stays.forceUnmount = true;
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(stays, 0));
        assertSame(refuses, stays.mount, "still mounted");
        assertEquals(Map.of("status", "uncertain", "mounted", true, "failedWrites", 0L),
                MountOps.unmountResult(stays, MountOps.UnmountStatus.UNCERTAIN));
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(stays, 0));
        assertEquals(2, refuses.forcedCalls, "every later unmount forces again");
        assertEquals(0, refuses.unmountCalls);
        assertEquals(0, refuses.closeCalls);
    }

    /**
     * macFUSE's library runs inside the worker, which gets every password. It's loaded only when
     * the file and every folder above it, as named and as resolved, belong to root or this user
     * and only administrators can change them otherwise. The paths are macOS paths, and on Windows
     * {@code /usr} has no drive, so it isn't absolute.
     */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void macFuseLibraryMustBeReplaceableOnlyByAdministrators() {
        int me = 501;
        Path lib = Path.of("/usr/local/lib/libfuse.2.dylib");
        Path real = Path.of("/usr/local/lib/libfuse.2.0.dylib");
        List<Path> chain = MacFuseMount.checkedPaths(lib, real);
        assertEquals(List.of(lib, Path.of("/usr/local/lib"), Path.of("/usr/local"), Path.of("/usr"), Path.of("/"), real), chain);
        MacFuseMount.Owner root = new MacFuseMount.Owner(0, 0, 0755);
        assertNull(MacFuseMount.untrusted(chain, p -> root, me));
        // Homebrew on Intel Macs: /usr/local/lib belongs to the user and the admin group.
        assertNull(MacFuseMount.untrusted(chain, p -> p.equals(Path.of("/usr/local/lib"))
                ? new MacFuseMount.Owner(me, 80, 0775) : root, me));
        // Refused: another owner, a group that isn't admin or wheel, everyone, unreadable.
        String other = MacFuseMount.untrusted(chain, p -> p.equals(real) ? new MacFuseMount.Owner(502, 20, 0755) : root, me);
        assertTrue(other != null && other.contains("another account"), other);
        String staff = MacFuseMount.untrusted(chain, p -> p.equals(Path.of("/usr/local")) ? new MacFuseMount.Owner(0, 20, 0775) : root, me);
        assertTrue(staff != null && staff.contains("its group"), staff);
        String everyone = MacFuseMount.untrusted(chain, p -> p.equals(lib) ? new MacFuseMount.Owner(0, 0, 0757) : root, me);
        assertTrue(everyone != null && everyone.contains("every account"), everyone);
        assertTrue(MacFuseMount.untrusted(chain, p -> p.equals(Path.of("/usr")) ? null : root, me).contains("can't be checked"));
        // Each refusal names the item, whose it is, and what an administrator can do about it.
        // Homebrew set up by another account on an Intel Mac owns /usr/local/lib.
        String homebrew = MacFuseMount.untrusted(chain, p -> p.equals(Path.of("/usr/local/lib"))
                ? new MacFuseMount.Owner(502, 80, 0755, "jane", "admin") : root, me);
        assertEquals("/usr/local/lib belongs to another account (jane). Fix it with: sudo chown -h root /usr/local/lib", homebrew);
        assertTrue(other.contains("(user ID 502)") && other.endsWith("sudo chown -h root " + real), other);
        assertTrue(MacFuseMount.untrusted(chain, p -> p.equals(Path.of("/usr/local")) ? new MacFuseMount.Owner(0, 20, 0775, "root", "staff")
                : root, me).endsWith("(staff). Fix it with: sudo chmod g-w /usr/local"));
        assertTrue(everyone.endsWith("Fix it with: sudo chmod o-w " + lib), everyone);
        List<Path> bundle = MacFuseMount.checkedPaths(MacFuseMount.BUNDLE_FILES.getFirst(), MacFuseMount.BUNDLE_FILES.getFirst());
        String longest = "engine: Lockwell won't load macFUSE: " + MacFuseMount.untrusted(bundle,
                p -> p.equals(MacFuseMount.BUNDLE_FILES.getFirst()) ? new MacFuseMount.Owner(502, 20, 0755, "jane", "staff") : root, me);
        assertTrue(longest.length() <= 300, "the Rust client keeps 300 characters of a message: " + longest.length());
        String framework = MacFuseMount.untrusted(bundle, p -> p.equals(Path.of("/Library/Filesystems"))
                ? new MacFuseMount.Owner(502, 20, 0755, "jane", "staff") : root, me);
        assertEquals("/Library/Filesystems belongs to another account (jane). Fix it with: sudo chown -h root /Library/Filesystems",
                framework);
        assertTrue(MacFuseMount.untrusted(chain, p -> {
            throw new IllegalStateException("no attributes");
        }, me).contains("can't be checked"));
        // A process whose user ID can't be read trusts only root.
        assertTrue(MacFuseMount.untrusted(chain, p -> new MacFuseMount.Owner(me, 0, 0755), -1).contains("another account"));
    }

    /** Failed writes stay on the handle after a clean unmount, so a repeated unmount still reports them. */
    @Test
    void failedWritesOutliveTheMount() {
        BusyThenFreeMount mount = new BusyThenFreeMount(0);
        Session session = session(mount, new OpenHandles());
        session.failedWrites.failed("/a");
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(session, 0));
        assertEquals(Map.of("status", "clean", "mounted", false, "failedWrites", 1L),
                MountOps.unmountResult(session, MountOps.unmount(session, 0)));
        assertFalse(session.writeStateUnknown, "the vault itself is consistent");
    }

    @Test
    void aMountThatStaysSaysSo() {
        FailingMount mount = new FailingMount(new UnmountFailedException("Filesystem in use"));
        Session session = session(mount, new OpenHandles());
        MountOps.UnmountStatus status = MountOps.unmount(session, 0);
        assertEquals(Map.of("status", "openHandles", "mounted", true, "failedWrites", 0L), MountOps.unmountResult(session, status));
        assertFalse(session.writeStateUnknown);
    }

    /** A FUSE loop that never ran: close() releases it at once. */
    private static Fuse idleFuse() {
        FuseOperations ops = (FuseOperations) Proxy.newProxyInstance(FuseOperations.class.getClassLoader(),
                new Class<?>[]{FuseOperations.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "supportedOperations" -> EnumSet.noneOf(FuseOperations.Operation.class);
                    default -> null;
                });
        return new Fuse(ops, allocator -> allocator.allocate(8)) {
            @Override
            protected void bind(FuseOperations.Operation operation) {
            }

            @Override
            protected FuseMount mount(List<String> args) {
                throw new UnsupportedOperationException();
            }
        };
    }

    private static FuseNioAdapter quietAdapter() {
        return (FuseNioAdapter) Proxy.newProxyInstance(FuseNioAdapter.class.getClassLoader(),
                new Class<?>[]{FuseNioAdapter.class}, (proxy, method, args) -> null);
    }

    /** A mount of the worker's own whose unmount command prints {@code stderr} and exits with {@code exit}. */
    private final class ScriptedMount extends LockwellFuseMount {
        private final String stderr;
        private final int exit;

        ScriptedMount(String stderr, int exit) {
            super(idleFuse(), quietAdapter(), tmp.resolve("mnt"));
            this.stderr = stderr;
            this.exit = exit;
        }

        @Override
        List<String> unmountCommand(String name, boolean force) {
            return List.of("/bin/sh", "-c", "printf '%s' \"$0\" >&2; exit " + exit, stderr);
        }

        @Override
        boolean saysNotMounted(String text) {
            return text.contains("not currently mounted");
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void anUnmountCommandThatFindsNothingMountedSaysTheVolumeVanished() throws Exception {
        ScriptedMount vanished = new ScriptedMount("umount: mnt: not currently mounted", 1);
        vanished.unmount();
        assertTrue(vanished.vanished());
        assertFalse(vanished.writeStateUnknown(), "the FUSE loop ended normally");
        vanished.close();

        ScriptedMount clean = new ScriptedMount("", 0);
        clean.unmount();
        assertFalse(clean.writeStateUnknown() || clean.vanished());
        clean.close();

        ScriptedMount busy = new ScriptedMount("umount(/x/mnt): Resource busy -- try 'diskutil unmount'", 16);
        UnmountFailedException failure = assertThrows(UnmountFailedException.class, busy::unmount);
        assertTrue(failure.getMessage().contains("Resource busy"), "MountOps reads the reason from the message");
        assertFalse(busy.writeStateUnknown());

        // Through MountOps: nothing was open and nothing failed, so it's clean. After a failed
        // save it's uncertain, and stays so.
        Session session = session(new ScriptedMount("umount: mnt: not currently mounted", 1), new OpenHandles());
        assertEquals(MountOps.UnmountStatus.CLEAN, MountOps.unmount(session, 0));
        assertNull(session.mount);
        Session failed = session(new ScriptedMount("umount: mnt: not currently mounted", 1), new OpenHandles());
        failed.failedWrites.failed("/a");
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(failed, 0));
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, MountOps.unmount(failed, 0));
    }

    /**
     * macOS: smbfs and some FUSE mounts refuse the full sync with ENOTSUP or ENOTTY. The sync is
     * asked again without the drive cache flush, and a volume that can't be synced as a whole at
     * all gets a per-vault flush so folder changes still receive a successful sync.
     */
    @Test
    void aMacVolumeSyncRetriesOnlyWhenFullSyncIsUnsupported() {
        List<Integer> asked = new java.util.ArrayList<>();
        java.util.function.Function<int[], java.util.function.IntUnaryOperator> answers = errnos -> flags -> {
            asked.add(flags);
            return errnos[asked.size() - 1];
        };
        java.util.function.BooleanSupplier unexpected = () -> { throw new AssertionError("unexpected fallback"); };
        assertTrue(VolumeSync.macSync(answers.apply(new int[] {0}), unexpected));
        assertEquals(List.of(VolumeSync.MAC_FULL_SYNC), asked);
        for (int unsupported : new int[] {45, 102, 25, 22}) {
            asked.clear();
            assertTrue(VolumeSync.macSync(answers.apply(new int[] {unsupported, 0}), unexpected), "errno " + unsupported);
            assertEquals(List.of(VolumeSync.MAC_FULL_SYNC, VolumeSync.MAC_WAIT), asked);
            asked.clear();
            assertTrue(VolumeSync.macSync(answers.apply(new int[] {unsupported, unsupported}), () -> true), "errno " + unsupported);
        }
        int eio = 5;
        asked.clear();
        assertFalse(VolumeSync.macSync(answers.apply(new int[] {eio}), unexpected));
        assertEquals(List.of(VolumeSync.MAC_FULL_SYNC), asked, "a real error isn't retried");
        asked.clear();
        assertFalse(VolumeSync.macSync(answers.apply(new int[] {45, eio}), unexpected));
        asked.clear();
        assertFalse(VolumeSync.macSync(answers.apply(new int[] {45, 45}), () -> false));
    }

    @Test
    void syncsTheVolumeOfALocalFolder() {
        assertTrue(VolumeSync.sync(tmp));
    }

    @Test
    void unmountCommandsAreFixedAndRecogniseAMissingMount() {
        assertEquals(List.of("/sbin/umount", "--", "mnt"), fskitCommand(false));
        assertEquals(List.of("/sbin/umount", "-f", "--", "mnt"), fskitCommand(true));
        LinuxFuseMount linux = linuxStandIn();
        assertTrue(linux.saysNotMounted("fusermount3: failed to unmount /run/user/1000/x: Invalid argument\nnot mounted"));
        assertTrue(linux.saysNotMounted("fusermount3: entry for /run/user/1000/x not found in /etc/mtab"));
        assertFalse(linux.saysNotMounted("fusermount3: failed to unmount /run/user/1000/x: Device or resource busy"));
        assertEquals("-u", linux.unmountCommand("mnt", false).get(1));
        assertTrue(linux.unmountCommand("mnt", false).getFirst().endsWith("fusermount3"));
    }

    /**
     * macFUSE mounts, through FSKit or the kernel extension before macOS 15.4, both go through
     * MacFuseMount: options that would expose the mount go, owner-only permissions are added,
     * and only FSKit gets its backend option.
     */
    @Test
    void macFuseFlagsDifferOnlyInTheBackend() {
        String defaults = "-ovolname=x -oauto_xattr -onoappledouble -oallow_other -oumask=0022";
        String kext = MountOps.macFuseFlags(defaults, false);
        String fskit = MountOps.macFuseFlags(defaults, true);
        assertFalse(kext.contains("allow_other") || fskit.contains("allow_other"), kext + " / " + fskit);
        assertTrue(kext.contains("-oumask=" + MountPrivacy.UMASK) && !kext.contains("0022"), kext);
        assertFalse(kext.contains("backend"), kext);
        assertEquals(kext + " -obackend=fskit", fskit);
    }

    private static List<String> fskitCommand(boolean force) {
        try {
            Constructor<MacFuseMount> constructor = MacFuseMount.class.getDeclaredConstructor(Fuse.class, FuseNioAdapter.class, Path.class);
            constructor.setAccessible(true);
            return constructor.newInstance(null, null, Path.of("/x/mnt")).unmountCommand("mnt", force);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static LinuxFuseMount linuxStandIn() {
        try {
            Constructor<LinuxFuseMount> constructor = LinuxFuseMount.class.getDeclaredConstructor(Fuse.class, FuseNioAdapter.class, Path.class);
            constructor.setAccessible(true);
            return constructor.newInstance(null, null, Path.of("/x/mnt"));
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void otherFailureOnReachableStorageIsUncertain() {
        UnmountFailedException e = new UnmountFailedException(new CommandFailed(
                "`fusermount3 -u -- mnt` returned with non-zero exit code 1", "fusermount3: entry for x not owned"));
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, unmountWith(e));
    }
}
