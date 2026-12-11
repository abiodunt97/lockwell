package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FuseNioAdapter;
import org.cryptomator.integrations.mount.Mount;
import org.cryptomator.integrations.mount.Mountpoint;
import org.cryptomator.integrations.mount.UnmountFailedException;
import org.cryptomator.jfuse.api.Fuse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * A FUSE mount that the worker builds itself, so it serves fuse-nio-adapter's file system with
 * Lockwell's additions ({@link LockwellFuseAdapter}): macFUSE ({@link MacFuseMount})
 * and Linux ({@link LinuxFuseMount}). It does what fuse-nio-adapter 7.1.0's own mounted volumes
 * do, with 3 differences that keep {@code unmount} honest (protocol section 4.11):
 *
 * <ul>
 * <li>An unmount command that says nothing is mounted there ends the mount with
 * {@link #vanished()} true: the volume went away without Lockwell (ejected in the file manager,
 * {@code diskutil unmount}, {@code fusermount3 -u}). {@link MountOps} then decides whether that
 * can have lost anything.</li>
 * <li>A FUSE loop that doesn't stop within 10 seconds after the unmount isn't retried. jfuse
 * 0.8.1 releases its resources even then, so a second try would look clean. The mount is gone,
 * but a request may still have been running: {@link #writeStateUnknown()} is true, and
 * {@link MountOps} answers {@code uncertain}.</li>
 * <li>What was open when the FUSE session ended is kept ({@link #openWhenDestroyed()}): a forced
 * eject ends it with files open, and they're closed for the program afterwards.</li>
 * </ul>
 */
abstract class LockwellFuseMount implements Mount {

    private static final Logger LOG = LoggerFactory.getLogger(LockwellFuseMount.class);
    private static final int UNMOUNT_TIMEOUT_SECONDS = 10;
    private static final Pattern FLAG_SPLIT = Pattern.compile("\\s++-");

    private final Fuse fuse;
    private final FuseNioAdapter adapter;
    private final Path mountPoint;
    private boolean unmounted;
    private volatile boolean vanished;
    private volatile boolean writeStateUnknown;

    LockwellFuseMount(Fuse fuse, FuseNioAdapter adapter, Path mountPoint) {
        this.fuse = fuse;
        this.adapter = adapter;
        this.mountPoint = mountPoint;
    }

    /** The unmount command for the mount point's name, run in its parent folder. */
    abstract List<String> unmountCommand(String name, boolean force);

    /** True when the unmount command's error output says nothing is mounted there. */
    abstract boolean saysNotMounted(String stderr);

    /** {@code flags} split into words the way fuse-nio-adapter's builders split them, in order. */
    static Set<String> splitFlags(String flags) {
        Set<String> words = new LinkedHashSet<>();
        FLAG_SPLIT.splitAsStream(" " + flags.trim()).filter(Predicate.not(String::isBlank)).map("-"::concat).forEach(words::add);
        return words;
    }

    /**
     * True when the mount ended without Lockwell being able to tell that every change reached
     * storage: the FUSE loop didn't stop in time.
     */
    boolean writeStateUnknown() {
        return writeStateUnknown;
    }

    /** True when the unmount found that the volume had already gone away without Lockwell. */
    boolean vanished() {
        return vanished;
    }

    /**
     * How many files and folders were open through the mount when its FUSE session ended, or 0
     * if it hasn't ended or that isn't known ({@link LockwellFuseAdapter#openWhenDestroyed()}).
     */
    int openWhenDestroyed() {
        return adapter instanceof LockwellFuseAdapter own ? Math.max(0, own.openWhenDestroyed()) : 0;
    }

    /**
     * False once the mount point is a plain folder again: the volume went away without
     * Lockwell. A mounted volume has a device of its own, so the mount point and its parent
     * differ. True when it can't be told, so nothing is ever taken for gone by mistake.
     */
    boolean stillMounted() {
        try {
            Object here = Files.getAttribute(mountPoint, "unix:dev", LinkOption.NOFOLLOW_LINKS);
            Object above = Files.getAttribute(mountPoint.getParent(), "unix:dev", LinkOption.NOFOLLOW_LINKS);
            return !here.equals(above);
        } catch (IOException | RuntimeException e) {
            return true;
        }
    }

    @Override
    public Mountpoint getMountpoint() {
        return Mountpoint.forPath(mountPoint);
    }

    @Override
    public void unmount() throws UnmountFailedException {
        runUnmount(false);
    }

    @Override
    public void unmountForced() throws UnmountFailedException {
        runUnmount(true);
    }

    /**
     * Runs the unmount command on the mount point's name in its parent folder. A failure's
     * message holds the command's own words, such as "Resource busy", which {@link MountOps}
     * reads to tell a busy mount from a broken one.
     */
    private void runUnmount(boolean force) throws UnmountFailedException {
        ProcessBuilder command = new ProcessBuilder(unmountCommand(mountPoint.getFileName().toString(), force));
        command.directory(mountPoint.getParent().toFile());
        try {
            Process process = command.start();
            if (!process.waitFor(UNMOUNT_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new UnmountFailedException("the unmount command timed out after " + UNMOUNT_TIMEOUT_SECONDS + "s");
            }
            if (process.exitValue() != 0) {
                String stderr = new String(process.getErrorStream().readAllBytes(), StandardCharsets.UTF_8);
                if (!saysNotMounted(stderr)) {
                    throw new UnmountFailedException("the unmount command failed with exit code " + process.exitValue() + ": "
                            + stderr.strip());
                }
                LOG.warn("The mount was already gone when it was unmounted");
                vanished = true;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UnmountFailedException(e);
        } catch (IOException e) {
            throw new UnmountFailedException(e);
        }
        unmounted = true;
        try {
            fuse.close();
        } catch (TimeoutException e) {
            LOG.warn("The FUSE loop didn't stop in time after the unmount");
            writeStateUnknown = true;
        }
    }

    @Override
    public void close() throws UnmountFailedException, IOException {
        if (!unmounted) {
            unmountForced();
        }
        try {
            fuse.close();
        } catch (TimeoutException e) {
            writeStateUnknown = true;
            throw new UnmountFailedException("the FUSE loop didn't stop in time", e);
        }
        adapter.close();
    }

    /** Releases what a failed mount left. Nothing is served. */
    static void closeQuietly(Fuse fuse, FuseNioAdapter adapter) {
        try {
            fuse.close();
        } catch (TimeoutException | RuntimeException ignored) {
            // The mount failed. Nothing is served.
        }
        try {
            adapter.close();
        } catch (IOException | RuntimeException ignored) {
            // The mount failed. Nothing is served.
        }
    }
}
