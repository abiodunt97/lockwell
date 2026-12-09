package dev.lockwell.worker;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The files whose changes failed to reach storage through a handle's mounts (protocol section
 * 4.11), each counted once however many of its open handles failed. A file is known by the path
 * it had in the vault when it was opened. The paths stay in this worker's memory: only the
 * number ever leaves it, and nothing logs them. Thread safe, because the mount provider's
 * threads add to it.
 */
final class FailedWrites {

    private final Set<String> files = ConcurrentHashMap.newKeySet();
    /** Set by {@code setReadOnly} (protocol section 4.19), never cleared. */
    private volatile boolean refusing;

    /** {@code file}, a path inside the vault, lost changes. */
    void failed(String file) {
        files.add(file);
    }

    /**
     * From now on the handle's mounts refuse every change, also through handles that are open
     * already (protocol section 4.19). Each file whose change is refused counts here.
     */
    void refuseChanges() {
        refusing = true;
    }

    /** True once {@link #refuseChanges} was called. */
    boolean refusesChanges() {
        return refusing;
    }

    /** How many different files lost changes so far. */
    long count() {
        return files.size();
    }

    @Override
    public String toString() {
        // Never the paths: they're names from inside the vault.
        return "FailedWrites[" + count() + "]";
    }
}
