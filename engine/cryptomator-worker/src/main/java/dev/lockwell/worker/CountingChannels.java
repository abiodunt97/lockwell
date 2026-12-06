package dev.lockwell.worker;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.channels.CompletionHandler;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.Path;
import java.util.Iterator;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.IntSupplier;

/**
 * The handles {@link CountingFileSystem} hands out. Each one passes every call to the handle it
 * wraps and gives its {@link OpenHandles.Ticket} back when it's closed: exactly once, and also
 * when the wrapped close throws.
 *
 * <p>A handle that could change a file and whose changes then fail to reach storage adds that
 * file to the view's failed writes (protocol section 4.11), so each file counts once. cryptofs 2.8.0
 * holds back the error of a chunk it failed to write until the next flush, force or close, and
 * the mount providers ignore an error from closing a file, so without the count nobody would
 * hear about it.
 */
final class CountingChannels {

    /** Set while {@link #flushing} runs a FUSE {@code flush} on this thread. */
    private static final ThreadLocal<Boolean> FLUSHING = new ThreadLocal<>();

    private CountingChannels() {
    }

    /**
     * Runs {@code flush}, a FUSE {@code flush} of 1 open file, on this thread. A file channel
     * forced inside it skips the force when nothing changed through it since its last full force,
     * so closing a file that was only read stays cheap.
     */
    static int flushing(IntSupplier flush) {
        FLUSHING.set(Boolean.TRUE);
        try {
            return flush.getAsInt();
        } finally {
            FLUSHING.remove();
        }
    }

    private static boolean isFlushing() {
        return FLUSHING.get() == Boolean.TRUE;
    }

    /** Adds a handle's file to the failed writes, the first time the handle fails only. */
    static final class FailureCount {
        private final FailedWrites total;
        private final String file;
        private final AtomicBoolean counted = new AtomicBoolean();

        /** {@code file} is the path in the vault the handle was opened with. */
        FailureCount(FailedWrites total, String file) {
            this.total = total;
            this.file = file;
        }

        void failed() {
            if (counted.compareAndSet(false, true)) {
                total.failed(file);
            }
        }
    }

    /**
     * A file channel. {@code close()} runs {@link #implCloseChannel()} once at most. A channel
     * opened for writing counts as changed from the start, because cryptofs writes a new file's
     * header and a truncation on open only at close. A changed channel forces the file to
     * storage before it closes, so a file a program saved and closed is on storage, not only in
     * a cache, by the time the mount reports nothing open and a lock can go ahead.
     *
     * <p>A force or close of a channel opened for writing that fails counts as a failed write.
     */
    static final class File extends FileChannel {
        private final FileChannel inner;
        private final OpenHandles.Ticket ticket;
        private final boolean writable;
        private final FailureCount failure;
        /** Changes through this channel that no full force has reached yet. */
        private volatile boolean changed;

        File(FileChannel inner, OpenHandles.Ticket ticket) {
            this(inner, ticket, false, new FailureCount(new FailedWrites(), "file"));
        }

        File(FileChannel inner, OpenHandles.Ticket ticket, boolean writable, FailureCount failure) {
            this.inner = inner;
            this.ticket = ticket;
            this.writable = writable;
            this.failure = failure;
            this.changed = writable;
        }

        @Override
        public int read(ByteBuffer dst) throws IOException {
            return inner.read(dst);
        }

        @Override
        public long read(ByteBuffer[] dsts, int offset, int length) throws IOException {
            return inner.read(dsts, offset, length);
        }

        @Override
        public int write(ByteBuffer src) throws IOException {
            changed = true;
            return inner.write(src);
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) throws IOException {
            changed = true;
            return inner.write(srcs, offset, length);
        }

        @Override
        public long position() throws IOException {
            return inner.position();
        }

        @Override
        public FileChannel position(long newPosition) throws IOException {
            inner.position(newPosition);
            return this;
        }

        @Override
        public long size() throws IOException {
            return inner.size();
        }

        @Override
        public FileChannel truncate(long size) throws IOException {
            changed = true;
            inner.truncate(size);
            return this;
        }

        /**
         * Inside {@link CountingChannels#flushing} a channel with nothing new since its last full
         * force does nothing. A failure counts as a failed write: cryptofs keeps the error of a
         * chunk it couldn't write, so those changes are lost.
         */
        @Override
        public void force(boolean metaData) throws IOException {
            boolean before = changed;
            if (isFlushing() && !before) {
                return;
            }
            // Cleared first, so a write while the force runs marks the channel again.
            if (metaData) {
                changed = false;
            }
            try {
                inner.force(metaData);
            } catch (IOException e) {
                changed |= before;
                if (writable || before) {
                    failure.failed();
                }
                throw e;
            }
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target) throws IOException {
            return inner.transferTo(position, count, target);
        }

        @Override
        public long transferFrom(ReadableByteChannel src, long position, long count) throws IOException {
            changed = true;
            return inner.transferFrom(src, position, count);
        }

        @Override
        public int read(ByteBuffer dst, long position) throws IOException {
            return inner.read(dst, position);
        }

        @Override
        public int write(ByteBuffer src, long position) throws IOException {
            changed = true;
            return inner.write(src, position);
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) throws IOException {
            changed |= mode != MapMode.READ_ONLY;
            return inner.map(mode, position, size);
        }

        @Override
        public MemorySegment map(MapMode mode, long offset, long size, Arena arena) throws IOException {
            changed |= mode != MapMode.READ_ONLY;
            return inner.map(mode, offset, size, arena);
        }

        @Override
        public FileLock lock(long position, long size, boolean shared) throws IOException {
            return inner.lock(position, size, shared);
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) throws IOException {
            return inner.tryLock(position, size, shared);
        }

        @Override
        protected void implCloseChannel() throws IOException {
            try {
                IOException failed = null;
                if (changed) {
                    try {
                        inner.force(true);
                    } catch (IOException e) {
                        failed = e;
                    }
                }
                try {
                    inner.close();
                } catch (IOException e) {
                    if (failed == null) {
                        failed = e;
                    } else {
                        failed.addSuppressed(e);
                    }
                }
                if (failed != null) {
                    if (writable || changed) {
                        failure.failed();
                    }
                    throw failed;
                }
            } finally {
                ticket.release();
            }
        }
    }

    /** A byte channel that isn't a file channel. A failed close of a writable one counts as a failed write. */
    static final class Seekable implements SeekableByteChannel {
        private final SeekableByteChannel inner;
        private final OpenHandles.Ticket ticket;
        private final FailureCount failure;

        Seekable(SeekableByteChannel inner, OpenHandles.Ticket ticket) {
            this(inner, ticket, null);
        }

        /** {@code failure} is null for a channel that can't change the file. */
        Seekable(SeekableByteChannel inner, OpenHandles.Ticket ticket, FailureCount failure) {
            this.inner = inner;
            this.ticket = ticket;
            this.failure = failure;
        }

        @Override
        public int read(ByteBuffer dst) throws IOException {
            return inner.read(dst);
        }

        @Override
        public int write(ByteBuffer src) throws IOException {
            return inner.write(src);
        }

        @Override
        public long position() throws IOException {
            return inner.position();
        }

        @Override
        public SeekableByteChannel position(long newPosition) throws IOException {
            inner.position(newPosition);
            return this;
        }

        @Override
        public long size() throws IOException {
            return inner.size();
        }

        @Override
        public SeekableByteChannel truncate(long size) throws IOException {
            inner.truncate(size);
            return this;
        }

        @Override
        public boolean isOpen() {
            return inner.isOpen();
        }

        @Override
        public void close() throws IOException {
            closeCounted(inner, ticket, failure);
        }
    }

    /**
     * Closes {@code inner} and gives {@code ticket} back. A failed close counts as a failed write
     * when {@code failure} isn't null.
     */
    private static void closeCounted(Closeable inner, OpenHandles.Ticket ticket, FailureCount failure)
            throws IOException {
        try {
            inner.close();
        } catch (IOException e) {
            if (failure != null) {
                failure.failed();
            }
            throw e;
        } finally {
            ticket.release();
        }
    }

    /** An asynchronous file channel. A failed close of a writable one counts as a failed write. */
    static final class Async extends AsynchronousFileChannel {
        private final AsynchronousFileChannel inner;
        private final OpenHandles.Ticket ticket;
        private final FailureCount failure;

        Async(AsynchronousFileChannel inner, OpenHandles.Ticket ticket) {
            this(inner, ticket, null);
        }

        /** {@code failure} is null for a channel that can't change the file. */
        Async(AsynchronousFileChannel inner, OpenHandles.Ticket ticket, FailureCount failure) {
            this.inner = inner;
            this.ticket = ticket;
            this.failure = failure;
        }

        @Override
        public long size() throws IOException {
            return inner.size();
        }

        @Override
        public AsynchronousFileChannel truncate(long size) throws IOException {
            inner.truncate(size);
            return this;
        }

        @Override
        public void force(boolean metaData) throws IOException {
            inner.force(metaData);
        }

        @Override
        public <A> void lock(long position, long size, boolean shared, A attachment,
                             CompletionHandler<FileLock, ? super A> handler) {
            inner.lock(position, size, shared, attachment, handler);
        }

        @Override
        public Future<FileLock> lock(long position, long size, boolean shared) {
            return inner.lock(position, size, shared);
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) throws IOException {
            return inner.tryLock(position, size, shared);
        }

        @Override
        public <A> void read(ByteBuffer dst, long position, A attachment, CompletionHandler<Integer, ? super A> handler) {
            inner.read(dst, position, attachment, handler);
        }

        @Override
        public Future<Integer> read(ByteBuffer dst, long position) {
            return inner.read(dst, position);
        }

        @Override
        public <A> void write(ByteBuffer src, long position, A attachment, CompletionHandler<Integer, ? super A> handler) {
            inner.write(src, position, attachment, handler);
        }

        @Override
        public Future<Integer> write(ByteBuffer src, long position) {
            return inner.write(src, position);
        }

        @Override
        public boolean isOpen() {
            return inner.isOpen();
        }

        @Override
        public void close() throws IOException {
            closeCounted(inner, ticket, failure);
        }
    }

    /** An input stream. */
    static final class Input extends InputStream {
        private final InputStream inner;
        private final OpenHandles.Ticket ticket;

        Input(InputStream inner, OpenHandles.Ticket ticket) {
            this.inner = inner;
            this.ticket = ticket;
        }

        @Override
        public int read() throws IOException {
            return inner.read();
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            return inner.read(b, off, len);
        }

        @Override
        public long skip(long n) throws IOException {
            return inner.skip(n);
        }

        @Override
        public int available() throws IOException {
            return inner.available();
        }

        @Override
        public void mark(int readlimit) {
            inner.mark(readlimit);
        }

        @Override
        public void reset() throws IOException {
            inner.reset();
        }

        @Override
        public boolean markSupported() {
            return inner.markSupported();
        }

        @Override
        public void close() throws IOException {
            try {
                inner.close();
            } finally {
                ticket.release();
            }
        }
    }

    /** An output stream. A failed close counts as a failed write. */
    static final class Output extends OutputStream {
        private final OutputStream inner;
        private final OpenHandles.Ticket ticket;
        private final FailureCount failure;

        Output(OutputStream inner, OpenHandles.Ticket ticket) {
            this(inner, ticket, new FailureCount(new FailedWrites(), "file"));
        }

        Output(OutputStream inner, OpenHandles.Ticket ticket, FailureCount failure) {
            this.inner = inner;
            this.ticket = ticket;
            this.failure = failure;
        }

        @Override
        public void write(int b) throws IOException {
            inner.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            inner.write(b, off, len);
        }

        @Override
        public void flush() throws IOException {
            inner.flush();
        }

        @Override
        public void close() throws IOException {
            closeCounted(inner, ticket, failure);
        }
    }

    /** A directory stream. Its entries are paths of the view. */
    static final class Directory implements DirectoryStream<Path> {
        private final DirectoryStream<Path> inner;
        private final CountingFileSystem fs;
        private final OpenHandles.Ticket ticket;

        Directory(DirectoryStream<Path> inner, CountingFileSystem fs, OpenHandles.Ticket ticket) {
            this.inner = inner;
            this.fs = fs;
            this.ticket = ticket;
        }

        @Override
        public Iterator<Path> iterator() {
            Iterator<Path> entries = inner.iterator();
            return new Iterator<>() {
                @Override
                public boolean hasNext() {
                    return entries.hasNext();
                }

                @Override
                public Path next() {
                    return fs.wrap(entries.next());
                }

                @Override
                public void remove() {
                    entries.remove();
                }
            };
        }

        @Override
        public void close() throws IOException {
            try {
                inner.close();
            } finally {
                ticket.release();
            }
        }
    }
}
