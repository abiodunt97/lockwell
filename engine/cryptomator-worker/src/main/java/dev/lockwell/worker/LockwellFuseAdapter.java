package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FuseNioAdapter;
import org.cryptomator.jfuse.api.FileInfo;
import org.cryptomator.jfuse.api.FuseOperations;
import org.cryptomator.jfuse.api.FuseOperationsDecorator;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.EnumSet;
import java.util.Set;

/**
 * fuse-nio-adapter's file system with what Lockwell adds on every FUSE mount the worker builds
 * itself (macOS through FSKit, Linux): a FUSE {@code flush}.
 *
 * <p>fuse-nio-adapter 7.1.0 has no {@code flush}. It forces a file only in {@code release},
 * and catches and logs the error there, and every kernel ignores what {@code release} answers.
 * cryptofs 2.8.0 holds back the error of a chunk it couldn't write until the next flush, force
 * or close. So a save that failed (a full disk, a share that went away) looked like it worked to
 * the program. Here {@code flush}, which the kernel sends when a program closes the file, forces
 * the open file, and a failure reaches the program as an error from {@code close}. A file that
 * nothing changed through since its last force isn't forced again
 * ({@link CountingChannels#flushing}), so closing a file that was only read stays cheap.
 *
 * <p>Everything else goes to the wrapped adapter unchanged.
 */
abstract class LockwellFuseAdapter implements FuseNioAdapter, FuseOperationsDecorator {

    protected final FuseNioAdapter inner;

    LockwellFuseAdapter(FuseNioAdapter inner) {
        this.inner = inner;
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
        return ops;
    }

    /**
     * Forces the open file, as {@code fsync} does, unless nothing changed through it since its
     * last force. A failure is {@code EIO}, which the program gets from {@code close}.
     */
    @Override
    public int flush(String path, FileInfo fi) {
        return CountingChannels.flushing(() -> inner.fsync(path, 0, fi));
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
