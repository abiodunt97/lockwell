package dev.lockwell.worker;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.channels.FileChannel;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.IntUnaryOperator;

/**
 * Makes every change on the volume that holds a vault durable, after a mount of it ended
 * (protocol section 4.11). File contents are forced when each file closes, but cryptofs doesn't
 * force what it changes in folders: a new folder's {@code dir.c9r}, renames and deletes. A
 * power cut after a lock could then leave an empty {@code dir.c9r}, which hides the whole folder.
 *
 * <p>1 call per lock, whatever the vault's size: {@code syncfs} on Linux (through an open
 * descriptor of the vault folder) and {@code sync_volume_np} with {@code SYNC_VOLUME_WAIT} and
 * {@code SYNC_VOLUME_FULLSYNC} on macOS. Both write out only that volume, not every mounted file
 * system as {@code sync} would (a hung network share elsewhere can't block a lock). Windows
 * isn't covered: a volume flush there needs administrator rights.
 *
 * <p>Only a real failure counts. macOS smbfs and some FUSE mounts refuse the full sync (it flushes
 * the drive's own cache, which a network share doesn't have) with ENOTSUP or ENOTTY, so the sync
 * is asked again without it. If the volume refuses both operations as unsupported, flush the
 * vault's record files and directories individually. A failed flush reports uncertainty.
 */
final class VolumeSync {

    private static final Logger LOG = LoggerFactory.getLogger(VolumeSync.class);

    /** {@code O_RDONLY | O_CLOEXEC} on Linux (the same on x86_64 and aarch64). */
    private static final int LINUX_OPEN_FLAGS = 0x80000;
    private static final Set<String> VAULT_RECORDS = Set.of("dir.c9r", VaultAudit.DIR_ID_BACKUP,
            "name.c9s", "symlink.c9r");

    private VolumeSync() {
    }

    /**
     * Syncs the volume that holds {@code dir}. True when it's done, or on a system this doesn't
     * cover (Windows). False when the call failed: the changes may not be on storage.
     */
    static boolean sync(Path dir) {
        return switch (MountProviders.Os.current()) {
            case MAC -> syncMac(dir);
            case LINUX -> syncLinux(dir);
            default -> true;
        };
    }

    @SuppressWarnings("restricted")
    private static Optional<MethodHandle> function(String name, FunctionDescriptor descriptor, Linker.Option... options) {
        Linker linker = Linker.nativeLinker();
        return linker.defaultLookup().find(name).map(symbol -> linker.downcallHandle(symbol, descriptor, options));
    }

    /** macOS {@code errno} values that mean "this file system can't do that". */
    private static final Set<Integer> MAC_UNSUPPORTED = Set.of(45 /* ENOTSUP */, 102 /* EOPNOTSUPP */,
            25 /* ENOTTY */, 22 /* EINVAL */);
    /** {@code SYNC_VOLUME_WAIT} alone. */
    static final int MAC_WAIT = 0x02;
    /** {@code SYNC_VOLUME_FULLSYNC | SYNC_VOLUME_WAIT}. */
    static final int MAC_FULL_SYNC = 0x01 | MAC_WAIT;
    /**
     * The macOS decision: {@code sync} takes the flags and answers 0 or an {@code errno} value,
     * as {@code sync_volume_np} does. A full sync first, then a sync without the drive cache flush
     * when the file system can't do the full one. If neither operation is supported, sync the
     * vault itself. An I/O error is never retried as an unsupported operation.
     */
    static boolean macSync(IntUnaryOperator sync, BooleanSupplier syncVault) {
        int full = sync.applyAsInt(MAC_FULL_SYNC);
        if (full == 0) {
            return true;
        }
        if (!MAC_UNSUPPORTED.contains(full)) {
            LOG.warn("Syncing the vault's volume failed with error {}", full);
            return false;
        }
        int waited = sync.applyAsInt(MAC_WAIT);
        if (waited == 0) {
            return true;
        }
        if (MAC_UNSUPPORTED.contains(waited)) {
            return syncVault.getAsBoolean();
        }
        LOG.warn("Syncing the vault's volume failed with error {}", waited);
        return false;
    }

    private static boolean syncMac(Path dir) {
        try (Arena arena = Arena.ofConfined()) {
            Optional<MethodHandle> sync = function("sync_volume_np",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
            if (sync.isEmpty()) {
                LOG.warn("sync_volume_np isn't available");
                return false;
            }
            MemorySegment path = arena.allocateFrom(dir.toString());
            MethodHandle call = sync.get();
            // sync_volume_np returns 0 or an errno value.
            return macSync(flags -> {
                try {
                    return (int) call.invokeExact(path, flags);
                } catch (Throwable t) {
                    throw new IllegalStateException(t);
                }
            }, () -> syncVaultRecords(dir));
        } catch (RuntimeException e) {
            LOG.warn("Syncing the vault's volume failed ({})", e.getClass().getSimpleName());
            return false;
        }
    }

    /** Flush small cryptofs records before their containing directories. File content was
     * already forced on close. The encrypted on-disk layout has fixed depth. */
    private static boolean syncVaultRecords(Path dir) {
        try {
            Path content = dir.resolve(VaultAudit.CONTENT_ROOT);
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)
                    || !Files.isDirectory(content, LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            Files.walkFileTree(content, Set.of(), 5, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path path, BasicFileAttributes attributes) throws IOException {
                    if (attributes.isDirectory()) {
                        throw new IOException("unexpected directory depth in the vault");
                    }
                    if (VAULT_RECORDS.contains(path.getFileName().toString())) {
                        if (!attributes.isRegularFile()) {
                            throw new IOException("an encrypted vault record is not a regular file");
                        }
                        force(path);
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult postVisitDirectory(Path path, IOException error) throws IOException {
                    if (error != null) {
                        throw error;
                    }
                    force(path);
                    return FileVisitResult.CONTINUE;
                }
            });
            force(dir);
            return true;
        } catch (IOException | RuntimeException e) {
            LOG.warn("Syncing the vault's records and directories failed ({})", e.getClass().getSimpleName());
            return false;
        }
    }

    private static void force(Path path) throws IOException {
        try (FileChannel file = FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            file.force(true);
        }
    }

    private static boolean syncLinux(Path dir) {
        try (Arena arena = Arena.ofConfined()) {
            // open is variadic. The mode after the flags is only read with O_CREAT.
            Optional<MethodHandle> open = function("open",
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
                    Linker.Option.firstVariadicArg(2));
            Optional<MethodHandle> syncfs = function("syncfs", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
                    Linker.Option.captureCallState("errno"));
            Optional<MethodHandle> close = function("close", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
            if (open.isEmpty() || syncfs.isEmpty() || close.isEmpty()) {
                LOG.warn("syncfs isn't available");
                return false;
            }
            MemorySegment path = arena.allocateFrom(dir.toString());
            int fd = (int) open.get().invokeExact(path, LINUX_OPEN_FLAGS);
            if (fd < 0) {
                LOG.warn("The vault folder couldn't be opened to sync its volume");
                return false;
            }
            try {
                StructLayout state = Linker.Option.captureStateLayout();
                MemorySegment captured = arena.allocate(state);
                int result = (int) syncfs.get().invokeExact(captured, fd);
                if (result == 0) {
                    return true;
                }
                int errno = (int) state.varHandle(MemoryLayout.PathElement.groupElement("errno")).get(captured, 0L);
                LOG.warn("Syncing the vault's volume failed with error {}", errno);
                return false;
            } finally {
                int ignored = (int) close.get().invokeExact(fd);
            }
        } catch (Throwable t) {
            LOG.warn("Syncing the vault's volume failed ({})", t.getClass().getSimpleName());
            return false;
        }
    }
}
