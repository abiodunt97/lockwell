package dev.lockwell.worker;

import org.cryptomator.integrations.mount.Mount;
import org.cryptomator.integrations.mount.Mountpoint;
import org.cryptomator.integrations.mount.UnmountFailedException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Constructor;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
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
     * Shaped like fuse-nio-adapter 7.0.1 {@code ProcessHelper.CommandFailedException}: the message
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
        Session session = new Session("0123456789abcdef0123456789abcdef", null, tmp, "b5d77645-c6e4-4b1a-9b75-292837438940");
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

    /** Pins the upstream shape the classification relies on (fuse-nio-adapter 7.0.1). */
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

    @Test
    void otherFailureOnReachableStorageIsUncertain() {
        UnmountFailedException e = new UnmountFailedException(new CommandFailed(
                "`fusermount3 -u -- mnt` returned with non-zero exit code 1", "fusermount3: entry for x not owned"));
        assertEquals(MountOps.UnmountStatus.UNCERTAIN, unmountWith(e));
    }
}
