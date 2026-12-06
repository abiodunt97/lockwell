package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FuseNioAdapter;

/**
 * fuse-nio-adapter's file system for a Linux FUSE mount, with the {@code flush} of
 * {@link LockwellFuseAdapter} and a {@code rename} that refuses flags.
 *
 * <p>jfuse 0.8.1 passes the flags of {@code renameat2} on, and fuse-nio-adapter 7.1.0 ignores
 * them and replaces the target. So {@code RENAME_EXCHANGE} ({@code mv --exchange a b}) would
 * destroy {@code b} instead of swapping the 2, and {@code RENAME_NOREPLACE} would replace what it
 * promised to keep. Any flag gives EINVAL here, which tells a program the file system can't do it,
 * and programs then fall back to a plain rename or their own check.
 */
final class LinuxFuseAdapter extends LockwellFuseAdapter {

    LinuxFuseAdapter(FuseNioAdapter inner) {
        super(inner);
    }

    @Override
    public int rename(String oldPath, String newPath, int flags) {
        return flags != 0 ? -errno().einval() : inner.rename(oldPath, newPath, flags);
    }
}
