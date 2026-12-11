package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.cryptomator.integrations.mount.Mount;

import java.nio.file.Path;

/**
 * One authenticated vault, known to the controller by an opaque handle. Only the executor
 * thread touches sessions, so no locking is needed. The open {@link CryptoFileSystem} holds the
 * only copy of the key (inside its cryptor). Closing the filesystem destroys it.
 */
final class Session {

    final String handle;
    final CryptoFileSystem fs;
    final Path vaultDir;
    final String vaultId;
    Mount mount;
    String provider;
    Path mountPoint;
    /** True while the mount is read-only. */
    boolean mountReadOnly;
    /** What is open on the mount, while there is one (protocol section 4.11). */
    OpenHandles openHandles;
    /**
     * Files whose changes failed to reach storage through a mount of this handle (protocol
     * section 4.11), each counted once. Kept until the handle closes, so every later
     * {@code unmount} still reports it.
     */
    final FailedWrites failedWrites = new FailedWrites();
    /**
     * True once an unmount couldn't confirm that every change reached storage, although the
     * mount is gone. Never cleared: a later {@code unmount} or {@code shutdown} of this handle
     * never answers clean.
     */
    boolean writeStateUnknown;
    /**
     * True when the mount turned out not to be private to this user right after mounting
     * (Windows, protocol section 4.11). Every unmount of it is forced: the drive was never handed
     * out, so nothing of the user's can be pending, and another account may hold a file open.
     */
    boolean forceUnmount;

    Session(String handle, CryptoFileSystem fs, Path vaultDir, String vaultId) {
        this.handle = handle;
        this.fs = fs;
        this.vaultDir = vaultDir;
        this.vaultId = vaultId;
    }

    boolean isMounted() {
        return mount != null;
    }

    @Override
    public String toString() {
        return "Session[mounted=" + isMounted() + "]";
    }
}
