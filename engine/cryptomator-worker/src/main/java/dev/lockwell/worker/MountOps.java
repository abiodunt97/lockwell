package dev.lockwell.worker;

import org.cryptomator.integrations.mount.Mount;
import org.cryptomator.integrations.mount.MountBuilder;
import org.cryptomator.integrations.mount.MountCapability;
import org.cryptomator.integrations.mount.MountFailedException;
import org.cryptomator.integrations.mount.MountService;
import org.cryptomator.integrations.mount.Mountpoint;
import org.cryptomator.integrations.mount.UnmountFailedException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

/**
 * {@code mount} and {@code unmount} (protocol section 4.11). Graceful unmount only, except for a
 * Windows drive that failed the privacy check right after mounting, which is removed by force.
 *
 * <p>Upstream notes that shape this class: {@code Mount.close()} on the macOS providers
 * force-unmounts when a graceful unmount hasn't succeeded yet, and the shared
 * {@code AbstractMount.close()} stops the FUSE loop whatever is open. So {@code close()} is
 * only ever called after {@link Mount#unmount()} or, for that drive, {@code unmountForced()}
 * returned normally. {@code unmountForced()} is never called on any other mount.
 *
 * <p>The local WinFsp provider's graceful {@code unmount()} only refuses while a file has
 * unsaved changes, so a file open in a program whose next write is still in its own buffer
 * would lose that write. The mount is therefore built on a {@link CountingFileSystem} view of
 * the vault, and {@code unmount} refuses while anything is open through it.
 */
final class MountOps {

    private static final Logger LOG = LoggerFactory.getLogger(MountOps.class);

    /**
     * How long {@code unmount} waits for open files on the mount to close before it answers
     * {@code openHandles}. Explorer, previews and virus scanners open files for a moment.
     */
    static final long OPEN_HANDLE_WAIT_MILLIS = 3_000;
    /** Pause between graceful unmount attempts that the provider refused as busy. */
    static final long BUSY_RETRY_MILLIS = 250;

    private static final Pattern DRIVE_ROOT = Pattern.compile("[A-Za-z]:\\\\");
    /**
     * Letters (Unicode {@code Alphabetic}), digits (Unicode {@code Numeric}), space, dot, dash and
     * underscore, 1 to 32 characters (protocol section 4.11). No commas or equals signs, which FUSE
     * treats as option syntax. The properties match Rust's {@code char::is_alphabetic} and
     * {@code char::is_numeric}, so the client checks exactly the same rule before sending.
     */
    private static final Pattern VOLUME_NAME =
            Pattern.compile("[\\p{IsAlphabetic}\\p{N}][\\p{IsAlphabetic}\\p{N} ._-]{0,31}");

    enum UnmountStatus {
        CLEAN("clean"), OPEN_HANDLES("openHandles"), STORAGE_UNAVAILABLE("storageUnavailable"), UNCERTAIN("uncertain");

        final String wire;

        UnmountStatus(String wire) {
            this.wire = wire;
        }
    }

    private MountOps() {
    }

    static void checkVolumeName(String name) throws WorkerException {
        if (!VOLUME_NAME.matcher(name).matches() || name.endsWith(" ") || name.endsWith(".")) {
            throw WorkerException.protocol("volumeName must be 1 to 32 letters, digits, spaces, dots, dashes or underscores");
        }
    }

    static Map<String, Object> mount(Session session, String rawMountPoint, boolean readOnly, Optional<String> volumeName,
                                     List<MountProviders.Selected> providers) throws WorkerException {
        return mount(session, rawMountPoint, readOnly, volumeName, Optional.empty(), providers);
    }

    /**
     * Mounts the vault, or with {@code root} only that folder of it (protocol section 4.11). The
     * root must be an existing folder in the vault with no link on the way: missing is
     * {@link ErrorCode#PAYLOAD_MISSING}, a link {@link ErrorCode#PATH_UNSAFE} and something that
     * isn't a folder {@link ErrorCode#INVALID_SELECTION}. Nothing outside it can be reached through
     * the mount (see {@link CountingFileSystem}).
     */
    static Map<String, Object> mount(Session session, String rawMountPoint, boolean readOnly, Optional<String> volumeName,
                                     Optional<String> root, List<MountProviders.Selected> providers) throws WorkerException {
        if (session.isMounted()) {
            throw new WorkerException(ErrorCode.ITEM_BUSY, "handle is already mounted");
        }
        Path mountPoint = Fs.absolute(rawMountPoint, "mountPoint");
        if (volumeName.isPresent()) {
            checkVolumeName(volumeName.get());
        }
        Path rootPath = null;
        if (root.isPresent()) {
            List<String> names = VaultPaths.parse(root.get(), "root", false);
            rootPath = VaultPaths.requireFolder(session.fs, names, "the mount root", session.vaultDir);
        }
        if (providers.isEmpty()) {
            throw new WorkerException(ErrorCode.DEPENDENCY_MISSING, "no supported local mount provider is installed");
        }
        MountProviders.Selected selected = providers.getFirst();
        MountService service = selected.service();
        Set<MountCapability> caps = service.capabilities();
        checkMountPoint(mountPoint, caps, MountProviders.Os.current());
        Mount mount;
        // The view enforces read-only itself, also where the provider can't.
        CountingFileSystem view = new CountingFileSystem(session.fs, rootPath, readOnly, session.failedWrites);
        boolean windows = selected.allowed().os() == MountProviders.Os.WINDOWS;
        boolean linux = selected.allowed().os() == MountProviders.Os.LINUX;
        boolean macFuse = "macFUSE".equals(selected.allowed().protocolName());
        if (windows && !caps.contains(MountCapability.MOUNT_FLAGS)) {
            throw new WorkerException(ErrorCode.MOUNT_FAILED, "the mount provider can't make the drive private");
        }
        boolean fskit = macFuse && MountProviders.macFuseUsesFskit(System.getProperty("os.version"));
        try {
            Path viewRoot = view.getPath(rootPath == null ? "/" : rootPath.toString());
            if (macFuse) {
                // MacFuseMount serves fuse-nio-adapter's file system with Lockwell's flush and what
                // FSKit needs on top (see FskitAdapter), through FSKit or the kernel extension.
                mount = MacFuseMount.mount(viewRoot, mountPoint, macFuseFlags(service.getDefaultMountFlags(), fskit), readOnly,
                        volumeName);
            } else if (linux) {
                // fuse-nio-adapter's own Linux mount, with a flush and a rename that refuses
                // flags on top (see LinuxFuseAdapter).
                mount = LinuxFuseMount.mount(viewRoot, mountPoint, MountProviders.sanitizeFlags(service.getDefaultMountFlags()),
                        readOnly);
            } else {
                mount = mountWithProvider(service, caps, viewRoot, mountPoint, readOnly, volumeName, windows);
            }
        } catch (MacFuseMount.UntrustedLibraryException e) {
            // The message names the item, its owner and the command that puts it right.
            LOG.warn("{}", e.getMessage());
            throw new WorkerException(ErrorCode.DEPENDENCY_MISSING, e.getMessage());
        } catch (MountFailedException e) {
            LOG.warn("Mount failed with provider {}", selected.allowed().protocolName());
            throw new WorkerException(ErrorCode.MOUNT_FAILED, "mount failed");
        } catch (RuntimeException | LinkageError e) {
            LOG.warn("Mount failed with provider {} ({})", selected.allowed().protocolName(), e.getClass().getSimpleName());
            throw new WorkerException(ErrorCode.MOUNT_FAILED, "mount failed");
        }
        return finishMount(session, mount, selected, mountPoint, view, windows);
    }

    /**
     * The mount flags of a macFUSE mount: the provider's defaults without options that would
     * expose the mount, owner-only permissions on every item, and with {@code fskit} the FSKit
     * backend. FSKit doesn't check the mounting user by itself, so there the mask is what keeps
     * other users out. The kernel extension checks the user, and the mask is a second line.
     */
    static String macFuseFlags(String defaultFlags, boolean fskit) {
        String flags = MountProviders.withUmask(MountProviders.sanitizeFlags(defaultFlags), MountPrivacy.UMASK);
        return fskit ? MountProviders.withBackend(flags, "fskit") : flags;
    }

    /** The provider's own mount builder, for WinFsp and an opted-in FUSE-T. */
    private static Mount mountWithProvider(MountService service, Set<MountCapability> caps, Path viewRoot, Path mountPoint,
                                           boolean readOnly, Optional<String> volumeName, boolean windows)
            throws MountFailedException {
        MountBuilder builder = service.forFileSystem(viewRoot);
        if (caps.contains(MountCapability.MOUNT_FLAGS)) {
            String flags = MountProviders.sanitizeFlags(service.getDefaultMountFlags());
            if (windows) {
                flags = MountProviders.withUmask(flags, readOnly ? MountPrivacy.READ_ONLY_UMASK : MountPrivacy.UMASK);
            }
            builder.setMountFlags(flags);
        }
        builder.setMountpoint(mountPoint);
        // WinFsp's own read-only switch replaces the mask with one that lets everyone
        // read, so on Windows the private read-only mask above does the job instead.
        if (readOnly && !windows && caps.contains(MountCapability.READ_ONLY)) {
            builder.setReadOnly(true);
        }
        if (volumeName.isPresent() && caps.contains(MountCapability.VOLUME_NAME)) {
            builder.setVolumeName(volumeName.get());
        }
        return builder.mount();
    }

    private static Map<String, Object> finishMount(Session session, Mount mount, MountProviders.Selected selected, Path mountPoint,
                                                   CountingFileSystem view, boolean windows) throws WorkerException {
        session.mount = mount;
        session.provider = selected.allowed().protocolName();
        session.mountPoint = mountPoint;
        session.mountReadOnly = view.refusesChanges();
        session.openHandles = view.handles();
        if (windows) {
            String problem = MountPrivacy.problem(mountPoint);
            if (problem != null) {
                LOG.warn("The mount isn't private ({}), removing it", problem);
                // By force, now and in every later unmount: another account may hold a file open
                // on it, and the drive is seconds old and was never handed out, so nothing of the
                // user's can be pending.
                session.forceUnmount = true;
                UnmountStatus removed = unmount(session);
                throw new WorkerException(ErrorCode.MOUNT_FAILED, removed == UnmountStatus.CLEAN && !session.isMounted()
                        ? "the unlocked drive wasn't private to this user (" + problem + "), so it was removed"
                        : "the unlocked drive isn't private to this user (" + problem + ") and couldn't be removed yet");
            }
        }
        String reported = mountPoint.toString();
        try {
            if (mount.getMountpoint() instanceof Mountpoint.WithPath withPath) {
                reported = withPath.path().toString();
            }
        } catch (RuntimeException ignored) {
            // Keep the requested mount point.
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("mountPoint", reported);
        result.put("provider", session.provider);
        return result;
    }

    private static void checkMountPoint(Path mountPoint, Set<MountCapability> caps, MountProviders.Os os) throws WorkerException {
        if (os == MountProviders.Os.WINDOWS) {
            if (!DRIVE_ROOT.matcher(mountPoint.toString()).matches() || !mountPoint.equals(mountPoint.getRoot())) {
                throw new WorkerException(ErrorCode.PATH_UNSAFE, "mountPoint must be a drive letter root such as V:\\");
            }
            if (!caps.contains(MountCapability.MOUNT_AS_DRIVE_LETTER)) {
                throw new WorkerException(ErrorCode.MOUNT_FAILED, "the mount provider can't mount to a drive letter");
            }
            if (Files.exists(mountPoint)) {
                throw new WorkerException(ErrorCode.DESTINATION_EXISTS, "drive letter is already in use");
            }
            return;
        }
        if (!caps.contains(MountCapability.MOUNT_TO_EXISTING_DIR)) {
            throw new WorkerException(ErrorCode.MOUNT_FAILED, "the mount provider can't mount to an existing directory");
        }
        try {
            BasicFileAttributes attrs = Files.readAttributes(mountPoint, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!Fs.isRealDirectory(attrs)) {
                throw new WorkerException(ErrorCode.PATH_UNSAFE, "mountPoint must be a real directory");
            }
            if (!TreeOps.isEmptyDirectory(mountPoint)) {
                throw new WorkerException(ErrorCode.DESTINATION_EXISTS, "mountPoint isn't empty");
            }
            @SuppressWarnings("unchecked")
            Set<PosixFilePermission> perms = (Set<PosixFilePermission>) Files.getAttribute(mountPoint, "posix:permissions", LinkOption.NOFOLLOW_LINKS);
            for (PosixFilePermission p : perms) {
                String name = p.name();
                if (name.startsWith("GROUP_") || name.startsWith("OTHERS_")) {
                    throw new WorkerException(ErrorCode.PATH_UNSAFE, "mountPoint must be private to the current user");
                }
            }
            String owner = Files.getOwner(mountPoint, LinkOption.NOFOLLOW_LINKS).getName();
            if (!owner.equals(System.getProperty("user.name"))) {
                throw new WorkerException(ErrorCode.PATH_UNSAFE, "mountPoint must be owned by the current user");
            }
        } catch (java.nio.file.NoSuchFileException e) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, "mountPoint doesn't exist");
        } catch (IOException | UnsupportedOperationException e) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "mountPoint can't be checked");
        }
    }

    /**
     * {@code mountActivity} (protocol section 4.17): how many files and folders are open through
     * the mount right now, how long nothing was opened or closed through it (0 while something is
     * open), and how many files' changes failed to reach storage so far.
     * {@link ErrorCode#INVALID_SELECTION} when the handle isn't mounted.
     */
    static Map<String, Object> activity(Session session) throws WorkerException {
        OpenHandles handles = session.openHandles;
        if (!session.isMounted() || handles == null) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, "handle isn't mounted");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("openHandles", (long) handles.count());
        result.put("idleMillis", handles.idleMillis());
        result.put("failedWrites", session.failedWrites.count());
        return result;
    }

    /**
     * {@code setReadOnly} (protocol section 4.19): the handle's mount refuses every change from
     * now on, also through files that are open already, until the handle closes. Reading still
     * works, and an unmount still writes out what was changed before. A change refused because of
     * it counts as a failed write. {@link ErrorCode#INVALID_SELECTION} when the handle isn't
     * mounted.
     */
    static Map<String, Object> setReadOnly(Session session) throws WorkerException {
        if (!session.isMounted()) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, "handle isn't mounted");
        }
        session.failedWrites.refuseChanges();
        return Map.of();
    }

    /**
     * The {@code unmount} result (protocol section 4.11): the status, whether the mount is still
     * there, and how many files' changes failed to reach storage through the handle's mounts.
     */
    static Map<String, Object> unmountResult(Session session, UnmountStatus status) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", status.wire);
        result.put("mounted", session.isMounted());
        result.put("failedWrites", session.failedWrites.count());
        return result;
    }

    /** {@link #unmount(Session, long)} with the standard wait of {@link #OPEN_HANDLE_WAIT_MILLIS}. */
    static UnmountStatus unmount(Session session) {
        return unmount(session, OPEN_HANDLE_WAIT_MILLIS);
    }

    /**
     * Graceful unmount. Never forces. Waits up to {@code waitMillis} in total for the mount to
     * be free: nothing open through the mount, and the provider's own graceful unmount not
     * refusing as busy (a running operation, unsaved changes, or on Linux and macOS a busy
     * mount). Answers {@code openHandles} if it isn't free by then, and the mount stays as it
     * is. While a file is open the provider isn't asked at all. Once the provider unmounted, the
     * mount resources are released and the session is no longer mounted, and on macOS and Linux
     * the vault's volume is synced ({@link VolumeSync}) before the answer is {@code clean}.
     *
     * <p>A volume that went away without Lockwell (ejected in the file manager,
     * {@code diskutil unmount}, {@code fusermount3 -u}) isn't waited for: its open files can't
     * close any more. It's {@code clean} when the mount was read-only, or when nothing was open,
     * no save had failed and the volume sync works. Otherwise it's {@code uncertain}.
     *
     * <p>{@code uncertain} with the mount gone (releasing the mount failed, an ejected volume
     * that may have lost a change, the FUSE loop didn't stop in time, or the sync failed) sticks
     * to the session: every later unmount answers {@code uncertain} too, never {@code clean},
     * also the unmount of a later mount of the same handle. On any other answer the mount stays
     * in place. The uncertainty also sticks after an unexpected exception from the provider, which
     * leaves the mount in place: how far it got can't be told, and its next unmount may find
     * nothing left to do and look clean.
     *
     * <p>A mount that failed the privacy check ({@link Session#forceUnmount}) is removed by force
     * instead, without waiting.
     */
    static UnmountStatus unmount(Session session, long waitMillis) {
        Mount mount = session.mount;
        if (mount == null) {
            return session.writeStateUnknown ? UnmountStatus.UNCERTAIN : UnmountStatus.CLEAN;
        }
        if (session.forceUnmount) {
            return removeByForce(session);
        }
        boolean uncertainBefore = session.writeStateUnknown;
        // A volume that went away without Lockwell can't have its open files closed any more:
        // a program's close never reaches the worker. Waiting for them would never end.
        LockwellFuseMount fuse = mount instanceof LockwellFuseMount own ? own : null;
        boolean gone = fuse != null && !fuse.stillMounted();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0, waitMillis));
        int openAtDetach;
        while (true) {
            if (!gone && !awaitNoOpenHandles(session.openHandles, deadline)) {
                gone = fuse != null && !fuse.stillMounted();
                if (!gone) {
                    return UnmountStatus.OPEN_HANDLES;
                }
            }
            openAtDetach = session.openHandles == null ? 0 : session.openHandles.count();
            try {
                mount.unmount();
                break;
            } catch (UnmountFailedException e) {
                if (loopTimedOut(e)) {
                    // As LockwellFuseMount does it: jfuse 0.8.1 has let go of the mount by now, so
                    // trying again would do nothing and look clean. A request may still have been
                    // running.
                    LOG.warn("The FUSE loop didn't stop in time after the unmount");
                    session.writeStateUnknown = true;
                    uncertainBefore = true;
                    break;
                }
                UnmountStatus status = classifyFailure(e, session);
                long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                if (status != UnmountStatus.OPEN_HANDLES || left <= 0) {
                    return status;
                }
                try {
                    Thread.sleep(Math.min(BUSY_RETRY_MILLIS, left));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return status;
                }
            } catch (RuntimeException | LinkageError e) {
                LOG.warn("Unmount failed unexpectedly ({})", e.getClass().getSimpleName());
                session.writeStateUnknown = true;
                return UnmountStatus.UNCERTAIN;
            }
        }
        // Graceful unmount succeeded. close() now only releases the FUSE loop and open file handles.
        boolean hadOpenHandles = openAtDetach > 0 || session.openHandles != null && session.openHandles.count() > 0;
        UnmountStatus status = UnmountStatus.CLEAN;
        try {
            mount.close();
        } catch (UnmountFailedException | IOException | RuntimeException e) {
            LOG.warn("Releasing mount resources failed ({})", e.getClass().getSimpleName());
            status = UnmountStatus.UNCERTAIN;
        }
        boolean readOnly = session.mountReadOnly;
        if (fuse != null) {
            // A forced eject ends the FUSE session without closing the open files, and
            // fuse-nio-adapter closes them then: what was open is counted at that moment.
            hadOpenHandles |= fuse.openWhenDestroyed() > 0;
            if (fuse.writeStateUnknown()) {
                status = UnmountStatus.UNCERTAIN;
            } else if ((gone || fuse.vanished()) && !readOnly && (hadOpenHandles || session.failedWrites.count() > 0)) {
                // Ejected while a program had a file open, or after a save failed: a change may
                // not have reached the worker. Ejected with nothing open and nothing failed, a
                // read-write mount is clean once the volume sync below works, and a read-only
                // mount is clean as it is: it can't have lost anything.
                LOG.warn("The volume was ejected while something on it may not have been saved");
                status = UnmountStatus.UNCERTAIN;
            }
        }
        session.mount = null;
        session.mountPoint = null;
        session.provider = null;
        session.openHandles = null;
        session.mountReadOnly = false;
        if (status == UnmountStatus.CLEAN && !readOnly && !VolumeSync.sync(session.vaultDir)) {
            status = UnmountStatus.UNCERTAIN;
        }
        if (uncertainBefore) {
            // An earlier mount of this handle ended uncertain: this one can't make it clean.
            status = UnmountStatus.UNCERTAIN;
        }
        if (status != UnmountStatus.CLEAN) {
            session.writeStateUnknown = true;
        }
        return status;
    }

    /**
     * Removes the mount by force, open files or not ({@link Session#forceUnmount}). {@code clean}
     * once it's gone. {@code uncertain} with the mount in place when the provider can't remove
     * it, and with the mount gone when its resources can't be released.
     */
    private static UnmountStatus removeByForce(Session session) {
        Mount mount = session.mount;
        try {
            mount.unmountForced();
        } catch (UnmountFailedException | RuntimeException | LinkageError e) {
            LOG.warn("Forced unmount failed ({})", e.getClass().getSimpleName());
            session.writeStateUnknown |= loopTimedOut(e);
            return UnmountStatus.UNCERTAIN;
        }
        UnmountStatus status = session.writeStateUnknown ? UnmountStatus.UNCERTAIN : UnmountStatus.CLEAN;
        try {
            mount.close();
        } catch (UnmountFailedException | IOException | RuntimeException e) {
            LOG.warn("Releasing mount resources failed ({})", e.getClass().getSimpleName());
            status = UnmountStatus.UNCERTAIN;
            session.writeStateUnknown = true;
        }
        session.mount = null;
        session.mountPoint = null;
        session.provider = null;
        session.openHandles = null;
        session.mountReadOnly = false;
        session.forceUnmount = false;
        return status;
    }

    /**
     * True when an unmount failed because the FUSE loop didn't stop in time. fuse-nio-adapter
     * 7.1.0's WinFsp mount stops the loop in {@code unmount} itself, and jfuse 0.8.1 releases
     * everything even when that takes too long.
     */
    private static boolean loopTimedOut(Throwable e) {
        return Errors.hasCause(e, TimeoutException.class);
    }

    /** True once nothing is open through the mount, false if something still is at {@code deadline}. */
    private static boolean awaitNoOpenHandles(OpenHandles handles, long deadline) {
        if (handles == null) {
            return true;
        }
        try {
            return handles.awaitNone(TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
        } catch (InterruptedException e) {
            // Stop waiting and leave the mount in place.
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static UnmountStatus classifyFailure(UnmountFailedException e, Session session) {
        StringBuilder text = new StringBuilder();
        int depth = 0;
        for (Throwable c = e; c != null && depth < 8; c = c.getCause(), depth++) {
            if (c.getMessage() != null) {
                text.append(c.getMessage().toLowerCase(Locale.ROOT)).append('\n');
            }
            String stderr = commandStderr(c);
            if (stderr != null) {
                text.append(stderr.toLowerCase(Locale.ROOT)).append('\n');
            }
        }
        String all = text.toString();
        if (all.contains("in use") || all.contains("busy")) {
            return UnmountStatus.OPEN_HANDLES;
        }
        if (!Errors.reachable(session.vaultDir)) {
            return UnmountStatus.STORAGE_UNAVAILABLE;
        }
        return UnmountStatus.UNCERTAIN;
    }

    /**
     * The output of a failed unmount command, if {@code t} carries one. On Linux and macOS,
     * fuse-nio-adapter 7.1.0 runs {@code fusermount3 -u} or {@code umount} and throws a
     * package-private {@code ProcessHelper.CommandFailedException} whose message only says the
     * command failed. The reason ("Device or resource busy", "Resource busy") is in its private
     * {@code stderr} field, so without it a mount with open files would look uncertain instead
     * of busy. Read only for classification, never logged or sent. Null if there is no such field
     * or it can't be read.
     */
    static String commandStderr(Throwable t) {
        for (Class<?> c = t.getClass(); c != null && c != Throwable.class; c = c.getSuperclass()) {
            Field field;
            try {
                field = c.getDeclaredField("stderr");
            } catch (NoSuchFieldException e) {
                continue;
            } catch (RuntimeException e) {
                return null;
            }
            if (field.getType() != String.class || Modifier.isStatic(field.getModifiers())) {
                return null;
            }
            try {
                field.setAccessible(true);
                return (String) field.get(t);
            } catch (ReflectiveOperationException | RuntimeException e) {
                return null;
            }
        }
        return null;
    }
}
