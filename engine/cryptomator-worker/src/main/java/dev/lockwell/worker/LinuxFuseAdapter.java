package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FileNameTranscoder;
import org.cryptomator.frontend.fuse.FuseNioAdapter;

import java.nio.file.Path;

/**
 * fuse-nio-adapter's file system for a Linux FUSE mount, with what {@link LockwellFuseAdapter}
 * adds and a {@code rename} that refuses flags.
 *
 * <p>jfuse 0.8.1 passes the flags of {@code renameat2} on, and fuse-nio-adapter 7.1.0 ignores
 * them and replaces the target. So {@code RENAME_EXCHANGE} ({@code mv --exchange a b}) would
 * destroy {@code b} instead of swapping the 2, and {@code RENAME_NOREPLACE} would replace what it
 * promised to keep. Any flag gives EINVAL here, which tells a program the file system can't do it,
 * and programs then fall back to a plain rename or their own check.
 */
final class LinuxFuseAdapter extends LockwellFuseAdapter {

    /** Wraps {@code inner}, which serves {@code root} with {@code names}. */
    LinuxFuseAdapter(FuseNioAdapter inner, Path root, FileNameTranscoder names, boolean readOnly) {
        super(inner, root, names, readOnly);
    }

    @Override
    public int rename(String oldPath, String newPath, int flags) {
        return flags != 0 ? -errno().einval() : renameChecked(oldPath, newPath, flags);
    }
}
