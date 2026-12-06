package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FuseNioAdapter;
import org.cryptomator.jfuse.api.DirFiller;
import org.cryptomator.jfuse.api.FileInfo;
import org.cryptomator.jfuse.api.Stat;

import java.util.Set;

/**
 * fuse-nio-adapter's file system for a macFUSE mount through FSKit (macOS 15.4 and later), with
 * the 2 things FSKit needs that the kernel extension doesn't, on top of the {@code flush} of
 * {@link LockwellFuseAdapter}. Measured with macFUSE 5.5 on macOS 26 and the libfuse debug log:
 *
 * <ul>
 * <li>Right after it creates a file or folder, FSKit sets the new item's owner. fuse-nio-adapter
 * ignores owners (a vault keeps none, every item is served as the mounting user) but doesn't
 * offer {@code chown}, so libfuse answers ENOSYS and every new file and folder fails, although it
 * was created. Here {@code chown} is accepted and ignored, as upstream's own unused
 * implementation does. On a read-only mount it's refused with EROFS, like every other change.</li>
 * <li>FSKit ignores {@code noappledouble}. A vault keeps no extended attributes, so macOS falls
 * back to AppleDouble files ({@code ._name}) for them, which would land in the vault and come
 * out as stray files on restore. Here those names and {@code .DS_Store} can't be seen or created,
 * which is what {@code noappledouble} does with the kernel extension.</li>
 * </ul>
 */
final class FskitAdapter extends LockwellFuseAdapter {

    private final boolean readOnly;

    FskitAdapter(FuseNioAdapter inner) {
        this(inner, false);
    }

    /** With {@code readOnly}, {@code chown} is refused like every other change. */
    FskitAdapter(FuseNioAdapter inner, boolean readOnly) {
        super(inner);
        this.readOnly = readOnly;
    }

    /** True for an AppleDouble file ({@code ._name}) or {@code .DS_Store}, judged by the last name of {@code path}. */
    static boolean isAppleDouble(String path) {
        String name = path.substring(path.lastIndexOf('/') + 1);
        return name.startsWith("._") || name.equals(".DS_Store");
    }

    @Override
    public Set<Operation> supportedOperations() {
        Set<Operation> ops = super.supportedOperations();
        if (ops.contains(Operation.CREATE)) {
            // A file system that can't create anything never gets an owner to set.
            ops.add(Operation.CHOWN);
        }
        return ops;
    }

    @Override
    public int chown(String path, int uid, int gid, FileInfo fi) {
        if (isAppleDouble(path)) {
            return -errno().enoent();
        }
        return readOnly ? -errno().erofs() : 0;
    }

    @Override
    public int getattr(String path, Stat stat, FileInfo fi) {
        return isAppleDouble(path) ? -errno().enoent() : inner.getattr(path, stat, fi);
    }

    @Override
    public int readdir(String path, DirFiller filler, long offset, FileInfo fi, int flags) {
        DirFiller visible = (name, stat, nextOffset, fillFlags) -> isAppleDouble(name) ? 0 : filler.fill(name, stat, nextOffset, fillFlags);
        return inner.readdir(path, visible, offset, fi, flags);
    }

    @Override
    public int create(String path, int mode, FileInfo fi) {
        return isAppleDouble(path) ? -errno().eacces() : inner.create(path, mode, fi);
    }

    @Override
    public int mknod(String path, short mode, int rdev) {
        return isAppleDouble(path) ? -errno().eacces() : inner.mknod(path, mode, rdev);
    }

    @Override
    public int mkdir(String path, int mode) {
        return isAppleDouble(path) ? -errno().eacces() : inner.mkdir(path, mode);
    }

    @Override
    public int symlink(String targetPath, String linkPath) {
        return isAppleDouble(linkPath) ? -errno().eacces() : inner.symlink(targetPath, linkPath);
    }

    @Override
    public int rename(String oldPath, String newPath, int flags) {
        return isAppleDouble(oldPath) || isAppleDouble(newPath) ? -errno().eacces() : inner.rename(oldPath, newPath, flags);
    }
}
