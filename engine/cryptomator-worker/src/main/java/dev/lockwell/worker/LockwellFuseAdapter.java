package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FileNameTranscoder;
import org.cryptomator.frontend.fuse.FuseNioAdapter;
import org.cryptomator.jfuse.api.FileInfo;
import org.cryptomator.jfuse.api.FuseOperations;
import org.cryptomator.jfuse.api.FuseOperationsDecorator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * fuse-nio-adapter's file system with what Lockwell adds on every FUSE mount the worker builds
 * itself (macOS through FSKit, Linux):
 *
 * <ul>
 * <li>A FUSE {@code flush}. fuse-nio-adapter 7.1.0 has no {@code flush}. It forces a file only in
 * {@code release}, and catches and logs the error there, and every kernel ignores what
 * {@code release} answers. cryptofs 2.12.1 holds back the error of a chunk it couldn't write
 * until the next flush, force or close. So a save that failed (a full disk, a share that went
 * away) looked like it worked to the program. Here {@code flush}, which the kernel sends when a
 * program closes the file, forces the open file, and a failure reaches the program as an error
 * from {@code close}. A file that nothing changed through since its last force isn't forced
 * again ({@link CountingChannels#flushing}), so closing a file that was only read stays
 * cheap.</li>
 * <li>An {@code rmdir} that never deletes anything inside the folder. fuse-nio-adapter's deletes
 * the folder's {@code ._*} and {@code .DS_Store} files first, also when the folder then turns out
 * not to be empty, and also when they're the only entries. Those can be files the user
 * protected, hidden on a macOS mount ({@link FskitAdapter}). Here a folder with any entry at all
 * is {@code ENOTEMPTY}, and an empty one is deleted on its own.</li>
 * <li>A {@code chmod} that's accepted and ignored, as {@code chown} is. A vault keeps no
 * permissions: fuse-nio-adapter's {@code chmod} changed the encrypted file's permissions in
 * storage, and {@code chmod 000} could stop a later restore from reading it.</li>
 * <li>New names that Lockwell couldn't restore are refused: {@code EINVAL} for a name that isn't
 * portable or is reserved, {@code EEXIST} for one that differs from another name in its folder
 * only in letter case or Unicode form ({@link NameGuard}). The counting view refuses them too.
 * This only answers with the right error first.</li>
 * <li>A {@code symlink} that answers {@code EPERM}, what a file system that doesn't support links
 * answers. The counting view refuses every new link, and fuse-nio-adapter turned that into
 * {@code EIO}, so programs reported an input/output error. jfuse 0.8.1 has no {@code link}
 * callback, so libfuse answers a hard link with {@code ENOSYS}, which Linux turns into
 * {@code EPERM} too and macOS passes on.</li>
 * <li>How much was open through the mount when the FUSE session ended. A volume ejected by force
 * ends the session without a {@code release} for its open files, and fuse-nio-adapter's
 * {@code destroy} then closes them, so afterwards nothing looks open
 * ({@link #openWhenDestroyed()}).</li>
 * </ul>
 *
 * <p>Everything else goes to the wrapped adapter unchanged.
 */
abstract class LockwellFuseAdapter implements FuseNioAdapter, FuseOperationsDecorator {

    private static final Logger LOG = LoggerFactory.getLogger(LockwellFuseAdapter.class);
    /** {@code EPERM}, 1 on Linux and macOS. jfuse 0.8.1's {@code Errno} doesn't offer it. */
    static final int EPERM = 1;

    protected final FuseNioAdapter inner;
    /** The folder the mount serves, a path of the counting view: what the wrapped adapter resolves paths against. */
    private final Path root;
    /** The wrapped adapter's name transcoder. */
    private final FileNameTranscoder names;
    /** True when nothing may change on the mount. */
    protected final boolean readOnly;
    private volatile int openWhenDestroyed = -1;

    /**
     * Wraps {@code inner}, which serves {@code root} with the name transcoder {@code names}, so
     * this adapter finds the same items for the same FUSE paths.
     */
    LockwellFuseAdapter(FuseNioAdapter inner, Path root, FileNameTranscoder names, boolean readOnly) {
        this.inner = inner;
        this.root = Objects.requireNonNull(root);
        this.names = Objects.requireNonNull(names);
        this.readOnly = readOnly;
    }

    @Override
    public FuseOperations delegate() {
        return inner;
    }

    @Override
    public Set<Operation> supportedOperations() {
        Set<Operation> ops = EnumSet.copyOf(inner.supportedOperations());
        if (ops.contains(Operation.FSYNC)) {
            ops.add(Operation.FLUSH);
        }
        // Always, so the open count is kept when the session ends.
        ops.add(Operation.DESTROY);
        return ops;
    }

    /**
     * The item a FUSE path names, the way fuse-nio-adapter 7.1.0 resolves it: the transcoded path
     * without its leading slashes, resolved against the root.
     */
    Path resolve(String path) {
        String nio = names.fuseToNio(path);
        int start = 0;
        while (start < nio.length() && nio.charAt(start) == '/') {
            start++;
        }
        return root.resolve(nio.substring(start));
    }

    /**
     * Forces the open file, as {@code fsync} does, unless nothing changed through it since its
     * last force. A failure is {@code EIO}, which the program gets from {@code close}.
     */
    @Override
    public int flush(String path, FileInfo fi) {
        return CountingChannels.flushing(() -> inner.fsync(path, 0, fi));
    }

    /**
     * Deletes the folder only if it's empty, counting every entry, also those a macOS mount
     * hides. Never deletes an entry inside it. {@code ENOTEMPTY} for a folder with entries,
     * {@code ENOTDIR} for anything that isn't a folder.
     */
    @Override
    public int rmdir(String path) {
        Path dir = resolve(path);
        try {
            BasicFileAttributes attrs = Files.readAttributes(dir, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!attrs.isDirectory()) {
                return -errno().enotdir();
            }
            try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir)) {
                if (entries.iterator().hasNext()) {
                    return -errno().enotempty();
                }
            }
            // cryptofs refuses a folder that isn't empty (DirectoryNotEmptyException), also
            // when something appeared since the listing.
            Files.delete(dir);
            return 0;
        } catch (NoSuchFileException e) {
            return -errno().enoent();
        } catch (NotDirectoryException e) {
            return -errno().enotdir();
        } catch (DirectoryNotEmptyException e) {
            return -errno().enotempty();
        } catch (AccessDeniedException e) {
            return readOnly ? -errno().erofs() : -errno().eacces();
        } catch (IOException | RuntimeException e) {
            LOG.warn("rmdir failed ({})", e.getClass().getSimpleName());
            return -errno().eio();
        }
    }

    /**
     * Accepted and ignored, like {@code chown}: a vault keeps no permissions, so nothing reaches
     * storage. {@code ENOENT} for an item that doesn't exist, {@code EROFS} on a read-only mount.
     */
    @Override
    public int chmod(String path, int mode, FileInfo fi) {
        if (readOnly) {
            return -errno().erofs();
        }
        try {
            Files.readAttributes(resolve(path), BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return 0;
        } catch (NoSuchFileException e) {
            return -errno().enoent();
        } catch (IOException | RuntimeException e) {
            return -errno().eio();
        }
    }

    @Override
    public int create(String path, int mode, FileInfo fi) {
        int refused = refuseNewName(path, null);
        return refused != 0 ? refused : inner.create(path, mode, fi);
    }

    @Override
    public int mknod(String path, short mode, int rdev) {
        int refused = refuseNewName(path, null);
        return refused != 0 ? refused : inner.mknod(path, mode, rdev);
    }

    @Override
    public int mkdir(String path, int mode) {
        int refused = refuseNewName(path, null);
        return refused != 0 ? refused : inner.mkdir(path, mode);
    }

    /**
     * Refused with {@code EPERM}: Lockwell can't restore a vault that holds a link. On a
     * read-only mount {@code EROFS}, like every other change.
     */
    @Override
    public int symlink(String targetPath, String linkPath) {
        return readOnly ? -errno().erofs() : -EPERM;
    }

    /** A plain rename, after the check of the new name. */
    protected int renameChecked(String oldPath, String newPath, int flags) {
        int refused = refuseNewName(newPath, oldPath);
        return refused != 0 ? refused : inner.rename(oldPath, newPath, flags);
    }

    /**
     * 0 when {@code path} may get its name ({@code movedFrom} is the item a rename moves there),
     * else the error for the program: {@code EINVAL} for a name Lockwell couldn't restore,
     * {@code EEXIST} for a name that differs from another one in its folder only in letter case
     * or Unicode form. 0 too when the check itself fails: the operation then fails or succeeds
     * on its own, and the counting view checks again.
     */
    int refuseNewName(String path, String movedFrom) {
        if (readOnly || !(root.getFileSystem() instanceof CountingFileSystem view)) {
            return 0;
        }
        try {
            view.checkNewName(resolve(path), movedFrom == null ? null : resolve(movedFrom));
            return 0;
        } catch (NameGuard.NameRefusedException e) {
            return -errno().einval();
        } catch (FileAlreadyExistsException e) {
            return -errno().eexist();
        } catch (IOException | RuntimeException e) {
            return 0;
        }
    }

    /**
     * Notes how much is open through the mount before the wrapped adapter's {@code destroy}
     * closes it. A forced eject ends the session with files still open.
     */
    @Override
    public void destroy() {
        openWhenDestroyed = root.getFileSystem() instanceof CountingFileSystem view ? view.handles().count() : 0;
        inner.destroy();
    }

    /**
     * How many files and folders were open through the mount when the FUSE session ended, or -1
     * while it hasn't.
     */
    int openWhenDestroyed() {
        return openWhenDestroyed;
    }

    // FuseOperationsDecorator (jfuse 0.8) doesn't pass these on.

    @Override
    public int ioctl(String path, int cmd, ByteBuffer arg, FileInfo fi, int flags, ByteBuffer data) {
        return inner.ioctl(path, cmd, arg, fi, flags, data);
    }

    @Override
    public int flock(String path, FileInfo fi, int op) {
        return inner.flock(path, fi, op);
    }

    @Override
    public int fallocate(String path, int mode, long offset, long length, FileInfo fi) {
        return inner.fallocate(path, mode, offset, length, fi);
    }

    @Override
    public boolean isInUse() {
        return inner.isInUse();
    }

    @Override
    public void close() throws IOException {
        inner.close();
    }
}
