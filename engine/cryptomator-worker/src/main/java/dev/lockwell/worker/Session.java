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
    /** What is open on the mount, while there is one (protocol section 4.11). */
    OpenHandles openHandles;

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
