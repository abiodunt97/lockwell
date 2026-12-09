package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.ProviderMismatchException;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The counting view the worker mounts (protocol section 4.11): what counts as open, that every
 * count is given back exactly once, and that everything else behaves like the wrapped
 * filesystem.
 */
class CountingFileSystemTest {

    private static final byte[] DATA = "synthetic bytes for the counting view".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path tmp;

    private static CountingFileSystem view() {
        return new CountingFileSystem(FileSystems.getDefault());
    }

    private static Path in(CountingFileSystem view, Path path) {
        return view.getPath(path.toString());
    }

    @Test
    void fileChannelsCountUntilTheyAreClosed() throws IOException {
        CountingFileSystem view = view();
        Path file = in(view, tmp.resolve("a.bin"));
        FileChannel writer = FileChannel.open(file, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        assertEquals(1, view.handles().count());
        FileChannel reader = FileChannel.open(file, StandardOpenOption.READ);
        assertEquals(2, view.handles().count());
        assertEquals(DATA.length, writer.write(ByteBuffer.wrap(DATA), 0));
        writer.close();
        writer.close();
        assertFalse(writer.isOpen());
        assertEquals(1, view.handles().count(), "a second close gives nothing back");
        assertEquals(DATA.length, reader.size());
        reader.close();
        assertEquals(0, view.handles().count());
    }

    @Test
    void byteChannelsStreamsAndDirectoryStreamsCount() throws IOException {
        CountingFileSystem view = view();
        Path dir = in(view, tmp);
        Path file = dir.resolve("x.txt");
        Files.write(file, DATA);
        Files.createDirectory(dir.resolve("sub"));
        assertEquals(0, view.handles().count());
        try (SeekableByteChannel channel = Files.newByteChannel(file)) {
            assertEquals(1, view.handles().count());
            assertInstanceOf(FileChannel.class, channel, "a file channel stays a file channel");
        }
        try (InputStream input = Files.newInputStream(file)) {
            assertEquals(1, view.handles().count());
            assertArrayEquals(DATA, input.readAllBytes());
        }
        try (OutputStream output = Files.newOutputStream(dir.resolve("y.txt"))) {
            assertEquals(1, view.handles().count());
            output.write(DATA);
        }
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir)) {
            assertEquals(1, view.handles().count());
            List<String> names = new ArrayList<>();
            for (Path entry : entries) {
                assertSame(view, entry.getFileSystem(), "entries are paths of the view");
                names.add(entry.getFileName().toString());
            }
            assertEquals(List.of("sub", "x.txt", "y.txt"), names.stream().sorted().toList());
        }
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir, "x*")) {
            List<String> names = new ArrayList<>();
            entries.forEach(entry -> names.add(entry.getFileName().toString()));
            assertEquals(List.of("x.txt"), names);
        }
        try (Stream<Path> listed = Files.list(dir)) {
            assertEquals(1, view.handles().count());
            assertEquals(3, listed.count());
        }
        try (Stream<Path> walked = Files.walk(dir)) {
            assertEquals(4, walked.count(), "the folder itself, sub, x.txt and y.txt");
        }
        assertArrayEquals(DATA, Files.readAllBytes(dir.resolve("y.txt")));
        assertEquals(0, view.handles().count());
    }

    @Test
    void failedOpensDontCount() {
        CountingFileSystem view = view();
        Path missing = in(view, tmp.resolve("missing.txt"));
        assertThrows(NoSuchFileException.class, () -> FileChannel.open(missing, StandardOpenOption.READ));
        assertThrows(NoSuchFileException.class, () -> Files.newInputStream(missing));
        assertThrows(NoSuchFileException.class, () -> Files.newByteChannel(missing));
        assertThrows(NoSuchFileException.class, () -> Files.newDirectoryStream(missing));
        assertEquals(0, view.handles().count());
    }

    @Test
    void aCloseThatThrowsStillGivesTheCountBackOnce() throws IOException {
        OpenHandles handles = new OpenHandles();
        CountingChannels.File channel = new CountingChannels.File(new CloseFails(), handles.open());
        assertEquals(1, handles.count());
        assertThrows(IOException.class, channel::close);
        assertEquals(0, handles.count());
        channel.close();
        assertEquals(0, handles.count());

        OutputStream failing = new OutputStream() {
            @Override
            public void write(int b) {
            }

            @Override
            public void close() throws IOException {
                throw new IOException("close failed");
            }
        };
        CountingChannels.Output output = new CountingChannels.Output(failing, handles.open());
        assertThrows(IOException.class, output::close);
        assertThrows(IOException.class, output::close);
        assertEquals(0, handles.count());

        DirectoryStream<Path> failingDir = new DirectoryStream<>() {
            @Override
            public Iterator<Path> iterator() {
                return List.<Path>of().iterator();
            }

            @Override
            public void close() throws IOException {
                throw new IOException("close failed");
            }
        };
        CountingChannels.Directory dir = new CountingChannels.Directory(failingDir, view(), handles.open());
        assertThrows(IOException.class, dir::close);
        assertThrows(IOException.class, dir::close);
        assertEquals(0, handles.count());
    }

    @Test
    void ticketsGiveTheirCountBackOnlyOnce() {
        OpenHandles handles = new OpenHandles();
        OpenHandles.Ticket a = handles.open();
        OpenHandles.Ticket b = handles.open();
        a.release();
        a.release();
        assertEquals(1, handles.count());
        b.release();
        assertEquals(0, handles.count());
    }

    @Test
    void manyThreadsOpeningAndClosingEndAtZero() throws Exception {
        CountingFileSystem view = view();
        Path file = in(view, tmp.resolve("shared.bin"));
        Files.write(file, DATA);
        Path dir = in(view, tmp);
        AtomicInteger peak = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<?>> tasks = new ArrayList<>();
            for (int t = 0; t < 8; t++) {
                tasks.add(pool.submit(() -> {
                    for (int i = 0; i < 200; i++) {
                        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
                            peak.accumulateAndGet(view.handles().count(), Math::max);
                            assertEquals(DATA.length, channel.size());
                        }
                        try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir)) {
                            entries.iterator().hasNext();
                        }
                    }
                    return null;
                }));
            }
            for (Future<?> task : tasks) {
                task.get(60, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertTrue(peak.get() >= 1);
        assertEquals(0, view.handles().count());
    }

    @Test
    void awaitNoneReturnsOnceTheLastHandleCloses() throws Exception {
        OpenHandles handles = new OpenHandles();
        assertTrue(handles.awaitNone(0));
        OpenHandles.Ticket a = handles.open();
        OpenHandles.Ticket b = handles.open();
        assertFalse(handles.awaitNone(50));
        Thread closer = new Thread(() -> {
            try {
                Thread.sleep(100);
                a.release();
                Thread.sleep(100);
                b.release();
            } catch (InterruptedException ignored) {
                a.release();
                b.release();
            }
        });
        long started = System.nanoTime();
        closer.start();
        assertTrue(handles.awaitNone(10_000));
        long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        assertTrue(waited >= 150 && waited < 5_000, "waited " + waited + " ms");
        closer.join();
        assertEquals(0, handles.count());
    }

    @Test
    void pathsBehaveLikeTheWrappedFilesystem() {
        CountingFileSystem view = view();
        Path raw = tmp.resolve("dir").resolve("sub").resolve("file.txt");
        Path path = in(view, raw);
        Path base = in(view, tmp);
        assertSame(view, path.getFileSystem());
        assertSame(view.provider(), path.getFileSystem().provider());
        assertEquals(raw.toString(), path.toString());
        assertEquals(raw.getFileName().toString(), path.getFileName().toString());
        assertSame(view, path.getFileName().getFileSystem());
        assertEquals(raw.getParent().toString(), path.getParent().toString());
        assertEquals(raw.getRoot().toString(), path.getRoot().toString());
        assertEquals(raw.getNameCount(), path.getNameCount());
        assertEquals(raw.getName(1).toString(), path.getName(1).toString());
        assertEquals(raw.subpath(1, 3).toString(), path.subpath(1, 3).toString());
        assertEquals(raw.isAbsolute(), path.isAbsolute());
        assertEquals(raw.toUri(), path.toUri());
        assertEquals(path, in(view, raw));
        assertEquals(path.hashCode(), in(view, raw).hashCode());
        assertEquals(0, path.compareTo(in(view, raw)));
        assertNotEquals(path, raw);
        assertNotEquals(raw, path);
        CountingFileSystem otherView = view();
        assertNotEquals(path, otherView.getPath(raw.toString()), "paths of 2 views are never equal");
        assertEquals(path, base.resolve("dir").resolve("sub").resolve("file.txt"));
        assertEquals(path, base.resolve("dir").resolve("x").resolve("..").resolve("sub").resolve("file.txt").normalize());
        assertEquals(tmp.relativize(raw).toString(), base.relativize(path).toString());
        assertEquals(raw.resolveSibling("other.txt").toString(), path.resolveSibling("other.txt").toString());
        assertTrue(path.startsWith(base));
        assertTrue(path.startsWith(tmp.toString()));
        assertTrue(path.endsWith("file.txt"));
        assertFalse(path.startsWith(tmp), "a path of another filesystem never matches");
        for (Path name : path) {
            assertSame(view, name.getFileSystem());
        }
        for (Path root : view.getRootDirectories()) {
            assertSame(view, root.getFileSystem());
        }
        assertTrue(view.getPathMatcher("glob:*.txt").matches(path.getFileName()));
        assertEquals(FileSystems.getDefault().getSeparator(), view.getSeparator());
        // A path of another provider is refused the way the wrapped filesystem refuses it.
        Path foreign = FileSystems.getFileSystem(URI.create("jrt:/")).getPath("modules");
        assertThrows(ProviderMismatchException.class, () -> path.resolve(foreign));
        assertThrows(ProviderMismatchException.class, () -> raw.resolve(foreign));
        // The provider takes only paths of the view, also raw paths of the wrapped filesystem.
        assertThrows(ProviderMismatchException.class, () -> view.provider().delete(raw));
        assertThrows(ProviderMismatchException.class,
                () -> view.provider().newFileChannel(raw, Set.of(StandardOpenOption.READ)));
        assertEquals(0, view.handles().count());
    }

    @Test
    void fileOperationsReachTheWrappedFilesystem() throws IOException {
        CountingFileSystem view = view();
        Path base = in(view, tmp);
        Path a = base.resolve("d").resolve("a.txt");
        Files.createDirectories(a.getParent());
        assertTrue(Files.isDirectory(tmp.resolve("d")));
        Files.write(a, DATA);
        assertArrayEquals(DATA, Files.readAllBytes(tmp.resolve("d").resolve("a.txt")));
        assertTrue(Files.exists(a));
        assertTrue(Files.notExists(base.resolve("nothing")));
        assertEquals(DATA.length, Files.size(a));
        FileTime time = FileTime.from(Instant.parse("2021-03-04T05:06:07Z"));
        Files.setLastModifiedTime(a, time);
        assertEquals(time, Files.getLastModifiedTime(tmp.resolve("d").resolve("a.txt")));
        assertEquals(DATA.length, Files.readAttributes(a, BasicFileAttributes.class).size());
        assertEquals((long) DATA.length, Files.getAttribute(a, "basic:size"));
        Path b = base.resolve("d").resolve("b.txt");
        Files.copy(a, b);
        Path c = base.resolve("c.txt");
        Files.move(b, c, StandardCopyOption.REPLACE_EXISTING);
        assertArrayEquals(DATA, Files.readAllBytes(tmp.resolve("c.txt")));
        assertFalse(Files.exists(tmp.resolve("d").resolve("b.txt")));
        assertTrue(Files.isSameFile(c, base.resolve("c.txt")));
        assertSame(view, c.toRealPath().getFileSystem());
        assertEquals(Files.getFileStore(tmp).name(), Files.getFileStore(c).name());
        Files.delete(c);
        assertFalse(Files.deleteIfExists(c));
        assertFalse(Files.exists(tmp.resolve("c.txt")));
        assertEquals(0, view.handles().count());
    }

    @Test
    void worksOverAVault() throws Exception {
        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path vaultDir = tmp.resolve("vault");
        vaults.initialize(vaultDir, "counting view password".toCharArray());
        VaultOps.Opened opened = vaults.authenticate(vaultDir, "counting view password".toCharArray());
        try (CryptoFileSystem cryptoFs = opened.fs()) {
            CountingFileSystem view = new CountingFileSystem(cryptoFs);
            Path root = view.getPath("/");
            Files.createDirectory(root.resolve("docs"));
            Path a = root.resolve("docs").resolve("a.txt");
            try (FileChannel channel = FileChannel.open(a, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                assertEquals(1, view.handles().count());
                channel.write(ByteBuffer.wrap(DATA));
            }
            assertEquals(0, view.handles().count());
            assertArrayEquals(DATA, Files.readAllBytes(cryptoFs.getPath("/docs/a.txt")), "the vault holds the bytes");
            Path b = root.resolve("docs").resolve("b.txt");
            Files.move(a, b);
            try (Stream<Path> listed = Files.list(root.resolve("docs"))) {
                assertEquals(List.of("b.txt"), listed.map(p -> p.getFileName().toString()).toList());
            }
            assertEquals(DATA.length, Files.readAttributes(b, BasicFileAttributes.class).size());
            assertEquals(Files.getFileStore(cryptoFs.getPath("/")).name(), Files.getFileStore(root).name());
            assertEquals(0, view.handles().count());
        }
    }

    @Test
    void aChangedFileIsForcedToStorageBeforeItCloses() throws IOException {
        OpenHandles handles = new OpenHandles();
        Recording read = new Recording();
        new CountingChannels.File(read, handles.open()).close();
        assertEquals(List.of("close"), read.calls, "a file that wasn't changed isn't forced");

        Recording written = new Recording();
        FileChannel channel = new CountingChannels.File(written, handles.open());
        channel.write(ByteBuffer.wrap(DATA));
        channel.close();
        assertEquals(List.of("write", "force", "close"), written.calls);
        assertEquals(0, handles.count());
    }

    @Test
    void aChannelOpenedForWritingIsForcedEvenWithoutAWrite() throws IOException {
        // cryptofs writes a new file's header and a truncation on open only when the file closes.
        OpenHandles handles = new OpenHandles();
        Recording created = new Recording();
        new CountingChannels.File(created, handles.open(), true, failures(new FailedWrites())).close();
        assertEquals(List.of("force", "close"), created.calls);

        Recording read = new Recording();
        new CountingChannels.File(read, handles.open(), false, failures(new FailedWrites())).close();
        assertEquals(List.of("close"), read.calls);
        assertEquals(0, handles.count());
    }

    @Test
    void writableOpensThroughTheViewAreForcedAndCountedWhenTheyFail() throws IOException {
        FailedWrites failed = new FailedWrites();
        CountingFileSystem view = new CountingFileSystem(FileSystems.getDefault(), null, false, failed);
        Path file = in(view, tmp.resolve("created.bin"));
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            assertInstanceOf(CountingChannels.File.class, channel);
        }
        assertTrue(Files.exists(file));
        assertEquals(0, view.failedWrites(), "nothing failed");
    }

    @Test
    void aFailedForceOrCloseOfAWritableChannelCountsOnce() throws IOException {
        FailedWrites failed = new FailedWrites();
        OpenHandles handles = new OpenHandles();

        // cryptofs keeps the error of a chunk it couldn't write: every later force fails too.
        Recording broken = new Recording();
        broken.forceFails = true;
        FileChannel channel = new CountingChannels.File(broken, handles.open(), true, failures(failed));
        channel.write(ByteBuffer.wrap(DATA));
        assertThrows(IOException.class, () -> channel.force(true));
        assertEquals(1, failed.count());
        assertThrows(IOException.class, channel::close);
        assertEquals(1, failed.count(), "1 file, counted once");
        assertEquals(List.of("write", "force", "force", "close"), broken.calls, "it's still closed");

        Recording closeFails = new Recording();
        closeFails.closeFails = true;
        assertThrows(IOException.class, new CountingChannels.File(closeFails, handles.open(), true, failures(failed))::close);
        assertEquals(2, failed.count());

        // A channel that couldn't change the file loses nothing when its close fails.
        Recording reader = new Recording();
        reader.closeFails = true;
        assertThrows(IOException.class, new CountingChannels.File(reader, handles.open(), false, failures(failed))::close);
        assertEquals(2, failed.count());

        OutputStream failing = new OutputStream() {
            @Override
            public void write(int b) {
            }

            @Override
            public void close() throws IOException {
                throw new IOException("close failed");
            }
        };
        assertThrows(IOException.class, new CountingChannels.Output(failing, handles.open(), failures(failed))::close);
        assertEquals(3, failed.count());
        assertEquals(0, handles.count());
    }

    /** 2 handles of 1 file that both fail count as 1 file, and a second file as another. */
    @Test
    void eachFileCountsOnceHoweverManyOfItsHandlesFail() throws IOException {
        FailedWrites failed = new FailedWrites();
        OpenHandles handles = new OpenHandles();
        for (String file : new String[] {"/folder/report.docx", "/folder/report.docx", "/folder/notes.txt"}) {
            Recording broken = new Recording();
            broken.forceFails = true;
            assertThrows(IOException.class, new CountingChannels.File(broken, handles.open(), true, failures(failed, file))::close);
        }
        assertEquals(2, failed.count());
        assertEquals("FailedWrites[2]", failed.toString(), "never the names");
        assertEquals(0, handles.count());
    }

    /**
     * A change that fails on its own counts as a failed write, not only a failed force or close:
     * cryptofs can fail a write when it can't load the chunk it changes, and the kernel may have
     * told the program it worked already. The error still reaches the caller.
     */
    @Test
    void aFailedWriteTruncationTransferOrMappingCounts() throws IOException {
        FailedWrites failed = new FailedWrites();
        OpenHandles handles = new OpenHandles();
        List<FileChannelCall> changes = List.of(
                c -> c.write(ByteBuffer.wrap(DATA)),
                c -> c.write(new ByteBuffer[] {ByteBuffer.wrap(DATA)}, 0, 1),
                c -> c.write(ByteBuffer.wrap(DATA), 7),
                c -> c.truncate(1),
                c -> c.transferFrom(java.nio.channels.Channels.newChannel(new java.io.ByteArrayInputStream(DATA)), 0, DATA.length),
                c -> c.map(FileChannel.MapMode.READ_WRITE, 0, 1));
        int file = 0;
        for (FileChannelCall change : changes) {
            FileChannel channel = new CountingChannels.File(new ChangesFail(), handles.open(), true, failures(failed, "/file" + file));
            IOException thrown = assertThrows(IOException.class, () -> change.call(channel));
            assertEquals("the share went away", thrown.getMessage(), "the program still gets the error");
            assertThrows(IOException.class, () -> change.call(channel));
            assertEquals(++file, failed.count(), "counted once per file");
            channel.close();
        }
        // A read-only mapping changes nothing, and a channel that can't change the file loses nothing.
        FileChannel reader = new CountingChannels.File(new ChangesFail(), handles.open(), false, failures(failed, "/reader"));
        assertThrows(IOException.class, () -> reader.map(FileChannel.MapMode.READ_ONLY, 0, 1));
        assertThrows(IOException.class, () -> reader.write(ByteBuffer.wrap(DATA)));
        reader.close();
        FileChannel writer = new CountingChannels.File(new ChangesFail(), handles.open(), true, failures(failed, "/writer"));
        assertThrows(IOException.class, () -> writer.map(FileChannel.MapMode.READ_ONLY, 0, 1));
        writer.close();
        assertEquals(changes.size(), failed.count());

        // The other handles count a failed write too. A closed channel fails every write.
        Files.write(tmp.resolve("closed.bin"), DATA);
        SeekableByteChannel closed = Files.newByteChannel(tmp.resolve("closed.bin"), StandardOpenOption.WRITE);
        closed.close();
        SeekableByteChannel seekable = new CountingChannels.Seekable(closed, handles.open(), failures(failed, "/seekable"));
        assertThrows(IOException.class, () -> seekable.write(ByteBuffer.wrap(DATA)));
        assertThrows(IOException.class, () -> seekable.truncate(0));
        seekable.close();
        assertEquals(changes.size() + 1, failed.count());
        OutputStream failing = new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                throw new IOException("the share went away");
            }
        };
        OutputStream output = new CountingChannels.Output(failing, handles.open(), failures(failed, "/output"));
        assertThrows(IOException.class, () -> output.write(DATA));
        output.close();
        assertEquals(changes.size() + 2, failed.count());

        java.nio.channels.AsynchronousFileChannel inner = java.nio.channels.AsynchronousFileChannel.open(tmp.resolve("closed.bin"),
                StandardOpenOption.WRITE);
        inner.close();
        java.nio.channels.AsynchronousFileChannel async = new CountingChannels.Async(inner, handles.open(), failures(failed, "/async"));
        java.util.concurrent.ExecutionException asked = assertThrows(java.util.concurrent.ExecutionException.class,
                () -> async.write(ByteBuffer.wrap(DATA), 0).get(5, TimeUnit.SECONDS));
        assertInstanceOf(IOException.class, asked.getCause());
        assertEquals(changes.size() + 3, failed.count());
        java.nio.channels.AsynchronousFileChannel handled = new CountingChannels.Async(inner, handles.open(), failures(failed, "/handled"));
        java.util.concurrent.CompletableFuture<Throwable> heard = new java.util.concurrent.CompletableFuture<>();
        handled.write(ByteBuffer.wrap(DATA), 0, null, new java.nio.channels.CompletionHandler<Integer, Void>() {
            @Override
            public void completed(Integer result, Void attachment) {
                heard.complete(null);
            }

            @Override
            public void failed(Throwable exc, Void attachment) {
                heard.complete(exc);
            }
        });
        assertInstanceOf(IOException.class, heard.join());
        assertEquals(changes.size() + 4, failed.count());
        async.close();
        handled.close();
        assertEquals(0, handles.count());
    }

    /** One change through a file channel. */
    @FunctionalInterface
    private interface FileChannelCall {
        void call(FileChannel channel) throws IOException;
    }

    /** A FUSE flush forces only a channel with changes no full force has reached yet. */
    @Test
    void aFlushForcesOnlyWhatChanged() throws IOException {
        OpenHandles handles = new OpenHandles();
        Recording reader = new Recording();
        FileChannel read = new CountingChannels.File(reader, handles.open(), false, failures(new FailedWrites()));
        assertEquals(0, flush(read));
        assertEquals(List.of(), reader.calls, "a file that was only read isn't forced");
        read.force(true);
        assertEquals(List.of("force"), reader.calls, "a program's own fsync always goes through");

        Recording writer = new Recording();
        FileChannel written = new CountingChannels.File(writer, handles.open(), true, failures(new FailedWrites()));
        assertEquals(0, flush(written));
        assertEquals(List.of("force"), writer.calls, "opened for writing counts as changed");
        assertEquals(0, flush(written));
        assertEquals(List.of("force"), writer.calls, "nothing new since then");
        written.write(ByteBuffer.wrap(DATA));
        assertEquals(0, flush(written));
        written.close();
        assertEquals(List.of("force", "write", "force", "close"), writer.calls, "nothing left to force at close");

        FailedWrites failed = new FailedWrites();
        Recording broken = new Recording();
        broken.forceFails = true;
        FileChannel failing = new CountingChannels.File(broken, handles.open(), true, failures(failed));
        assertEquals(-5, flush(failing), "the program gets an error from close");
        assertEquals(1, failed.count());
        assertThrows(IOException.class, failing::close);
        assertEquals(1, failed.count());
        read.close();
        assertEquals(0, handles.count());
    }

    /** What a FUSE flush handler does: force the open file, 0 or -EIO (5). */
    private static int flush(FileChannel channel) {
        return CountingChannels.flushing(() -> {
            try {
                channel.force(true);
                return 0;
            } catch (IOException e) {
                return -5;
            }
        });
    }

    private static CountingChannels.FailureCount failures(FailedWrites total) {
        return failures(total, "a file " + total.count() + " " + System.nanoTime());
    }

    private static CountingChannels.FailureCount failures(FailedWrites total, String file) {
        return new CountingChannels.FailureCount(total, file);
    }

    /** A file channel that records writes, forces and the close. Nothing else is used. */
    private static final class Recording extends FileChannel {
        final List<String> calls = new java.util.ArrayList<>();
        boolean forceFails;
        boolean closeFails;

        @Override
        public int read(ByteBuffer dst) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long read(ByteBuffer[] dsts, int offset, int length) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int write(ByteBuffer src) {
            calls.add("write");
            int n = src.remaining();
            src.position(src.limit());
            return n;
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long position() {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileChannel position(long newPosition) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long size() {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileChannel truncate(long size) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void force(boolean metaData) throws IOException {
            calls.add("force");
            if (forceFails) {
                throw new IOException("a chunk couldn't be written");
            }
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long transferFrom(ReadableByteChannel src, long position, long count) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int read(ByteBuffer dst, long position) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int write(ByteBuffer src, long position) {
            throw new UnsupportedOperationException();
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileLock lock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected void implCloseChannel() throws IOException {
            calls.add("close");
            if (closeFails) {
                throw new IOException("close failed");
            }
        }
    }

    /** A file channel whose every change fails, as cryptofs's when it can't load a chunk. Forces and closes work. */
    private static final class ChangesFail extends FileChannel {
        private static IOException failure() {
            return new IOException("the share went away");
        }

        @Override
        public int read(ByteBuffer dst) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long read(ByteBuffer[] dsts, int offset, int length) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int write(ByteBuffer src) throws IOException {
            throw failure();
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) throws IOException {
            throw failure();
        }

        @Override
        public long position() {
            return 0;
        }

        @Override
        public FileChannel position(long newPosition) {
            return this;
        }

        @Override
        public long size() {
            return 0;
        }

        @Override
        public FileChannel truncate(long size) throws IOException {
            throw failure();
        }

        @Override
        public void force(boolean metaData) {
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long transferFrom(ReadableByteChannel src, long position, long count) throws IOException {
            throw failure();
        }

        @Override
        public int read(ByteBuffer dst, long position) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int write(ByteBuffer src, long position) throws IOException {
            throw failure();
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) throws IOException {
            throw failure();
        }

        @Override
        public FileLock lock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected void implCloseChannel() {
        }
    }

    /** A file channel whose close always fails. Nothing else is used. */
    private static final class CloseFails extends FileChannel {
        @Override
        public int read(ByteBuffer dst) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long read(ByteBuffer[] dsts, int offset, int length) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int write(ByteBuffer src) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long position() {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileChannel position(long newPosition) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long size() {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileChannel truncate(long size) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void force(boolean metaData) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target) {
            throw new UnsupportedOperationException();
        }

        @Override
        public long transferFrom(ReadableByteChannel src, long position, long count) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int read(ByteBuffer dst, long position) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int write(ByteBuffer src, long position) {
            throw new UnsupportedOperationException();
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileLock lock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }

        @Override
        public FileLock tryLock(long position, long size, boolean shared) {
            throw new UnsupportedOperationException();
        }

        @Override
        protected void implCloseChannel() throws IOException {
            throw new IOException("close failed");
        }
    }

    @Test
    void idleTimeCountsFromTheLastOpenOrClose() throws Exception {
        OpenHandles handles = new OpenHandles();
        OpenHandles.Ticket ticket = handles.open();
        Thread.sleep(30);
        assertEquals(0, handles.idleMillis(), "something open is activity");
        ticket.release();
        assertTrue(handles.idleMillis() < 30, "closing is activity too");
        Thread.sleep(40);
        assertTrue(handles.idleMillis() >= 30, "idle since the close");
    }

    @Test
    void aReadOnlyViewReadsButNeverChangesAnything() throws IOException {
        Path file = tmp.resolve("kept.txt");
        Files.write(file, DATA);
        Files.createDirectory(tmp.resolve("folder"));
        CountingFileSystem view = new CountingFileSystem(FileSystems.getDefault(), null, true);
        Path dir = in(view, tmp);
        Path kept = dir.resolve("kept.txt");
        assertArrayEquals(DATA, Files.readAllBytes(kept), "reading works");
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir)) {
            assertTrue(entries.iterator().hasNext());
        }
        Class<java.nio.file.AccessDeniedException> denied = java.nio.file.AccessDeniedException.class;
        assertThrows(denied, () -> Files.write(kept, new byte[] {1}));
        assertThrows(denied, () -> Files.write(dir.resolve("new.txt"), DATA));
        assertThrows(denied, () -> FileChannel.open(kept, StandardOpenOption.APPEND));
        assertThrows(denied, () -> Files.newOutputStream(kept));
        assertThrows(denied, () -> Files.createDirectory(dir.resolve("new folder")));
        assertThrows(denied, () -> Files.delete(kept));
        assertThrows(denied, () -> Files.deleteIfExists(dir.resolve("folder")));
        assertThrows(denied, () -> Files.move(kept, dir.resolve("moved.txt")));
        assertThrows(denied, () -> Files.copy(kept, dir.resolve("copy.txt")));
        assertThrows(denied, () -> Files.setLastModifiedTime(kept, java.nio.file.attribute.FileTime.fromMillis(0)));
        java.nio.file.attribute.BasicFileAttributeView times =
                Files.getFileAttributeView(kept, java.nio.file.attribute.BasicFileAttributeView.class);
        assertEquals(DATA.length, times.readAttributes().size(), "attributes can still be read");
        assertThrows(denied, () -> times.setTimes(null, null, null));
        assertArrayEquals(DATA, Files.readAllBytes(file), "the file is unchanged");
        assertTrue(Files.isDirectory(tmp.resolve("folder")));
        assertFalse(Files.exists(tmp.resolve("new.txt")));
        assertEquals(0, view.handles().count());
    }

    @Test
    void linksCantBeCreatedOnAnyMount() throws IOException {
        CountingFileSystem view = view();
        Path dir = in(view, tmp);
        Files.write(dir.resolve("target.txt"), DATA);
        assertThrows(java.nio.file.AccessDeniedException.class,
                () -> Files.createSymbolicLink(dir.resolve("soft"), dir.resolve("target.txt")));
        assertThrows(java.nio.file.AccessDeniedException.class,
                () -> Files.createLink(dir.resolve("hard"), dir.resolve("target.txt")));
        assertFalse(Files.exists(tmp.resolve("soft"), java.nio.file.LinkOption.NOFOLLOW_LINKS));
        assertFalse(Files.exists(tmp.resolve("hard")));
    }

    /**
     * Protocol section 4.19: after the switch nothing changes any more, not even through files
     * that were open for writing before it, reading still works, and every file whose change was
     * refused counts once as a failed write.
     */
    @Test
    void aSwitchToReadOnlyRefusesEveryLaterChangeAndCountsIt() throws IOException {
        FailedWrites failed = new FailedWrites();
        CountingFileSystem view = new CountingFileSystem(FileSystems.getDefault(), null, false, failed);
        Path dir = in(view, tmp);
        Path kept = dir.resolve("kept.txt");
        Files.write(kept, DATA);
        FileChannel open = FileChannel.open(kept, StandardOpenOption.WRITE);
        OutputStream stream = Files.newOutputStream(dir.resolve("streamed.txt"));
        stream.write(DATA);
        assertEquals(0, view.failedWrites());
        failed.refuseChanges();
        assertFalse(view.refusesChanges(), "the mount itself was read-write, so its volume is still synced");
        Class<java.nio.file.AccessDeniedException> denied = java.nio.file.AccessDeniedException.class;
        assertThrows(denied, () -> open.write(ByteBuffer.wrap(new byte[] {1}), 0));
        assertThrows(denied, () -> open.truncate(0));
        assertThrows(denied, () -> stream.write(1));
        assertThrows(denied, () -> FileChannel.open(kept, StandardOpenOption.WRITE));
        assertThrows(denied, () -> Files.write(dir.resolve("new.txt"), DATA));
        assertThrows(denied, () -> Files.delete(kept));
        assertThrows(denied, () -> Files.move(kept, dir.resolve("moved.txt")));
        assertThrows(denied, () -> Files.setLastModifiedTime(kept, FileTime.fromMillis(0)));
        assertThrows(denied, () -> Files.createDirectory(dir.resolve("new folder")));
        assertArrayEquals(DATA, Files.readAllBytes(kept), "reading works and nothing changed");
        open.close();
        stream.close();
        assertArrayEquals(DATA, Files.readAllBytes(tmp.resolve("streamed.txt")), "what came before is kept");
        assertFalse(Files.exists(tmp.resolve("new.txt")));
        // kept.txt, streamed.txt and new.txt, each once: the refusals that lost data.
        assertEquals(3, view.failedWrites());
        assertEquals(0, view.handles().count());
    }

    /**
     * After the switch only a refused change that would have saved data counts: a write or
     * truncation through an open file, an open that truncates or creates a file, a copy. Opening
     * for writing alone, a time or attribute change, a writable mapping, a delete, a move and a
     * new folder are refused without counting, so the lock doesn't report lost changes that never
     * happened.
     */
    @Test
    void onlyRefusalsThatLoseDataCountAfterTheSwitch() throws IOException {
        FailedWrites failed = new FailedWrites();
        CountingFileSystem view = new CountingFileSystem(FileSystems.getDefault(), null, false, failed);
        Path dir = in(view, tmp);
        Path kept = dir.resolve("kept.txt");
        Files.write(kept, DATA);
        Files.write(dir.resolve("empty.txt"), new byte[0]);
        FileChannel open = FileChannel.open(kept, StandardOpenOption.READ, StandardOpenOption.WRITE);
        failed.refuseChanges();
        Class<java.nio.file.AccessDeniedException> denied = java.nio.file.AccessDeniedException.class;
        assertThrows(denied, () -> FileChannel.open(kept, StandardOpenOption.WRITE));
        assertThrows(denied, () -> FileChannel.open(kept, StandardOpenOption.APPEND));
        assertThrows(denied, () -> FileChannel.open(kept, StandardOpenOption.CREATE, StandardOpenOption.WRITE));
        assertThrows(denied, () -> Files.newOutputStream(kept, StandardOpenOption.APPEND));
        assertThrows(denied, () -> Files.setLastModifiedTime(kept, FileTime.fromMillis(0)));
        assertThrows(denied, () -> Files.getFileAttributeView(kept, java.nio.file.attribute.BasicFileAttributeView.class)
                .setTimes(null, FileTime.fromMillis(0), null));
        assertThrows(denied, () -> Files.setAttribute(kept, "basic:creationTime", FileTime.fromMillis(0)));
        assertThrows(denied, () -> open.map(FileChannel.MapMode.READ_WRITE, 0, DATA.length));
        assertThrows(denied, () -> Files.delete(kept));
        assertThrows(denied, () -> Files.move(kept, dir.resolve("moved.txt")));
        assertThrows(denied, () -> Files.createDirectory(dir.resolve("new folder")));
        assertEquals(0, view.failedWrites(), "nothing was lost so far");

        assertThrows(denied, () -> FileChannel.open(kept, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING));
        assertEquals(1, view.failedWrites(), "a truncation on open");
        assertThrows(denied, () -> FileChannel.open(dir.resolve("new.txt"), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE));
        assertEquals(2, view.failedWrites(), "a new file");
        assertThrows(denied, () -> Files.copy(kept, dir.resolve("copy.txt")));
        assertEquals(3, view.failedWrites(), "a copy");
        assertThrows(denied, () -> open.write(ByteBuffer.wrap(DATA), 0));
        assertEquals(3, view.failedWrites(), "kept.txt counts once");
        open.close();
        assertArrayEquals(DATA, Files.readAllBytes(tmp.resolve("kept.txt")));
        assertEquals(0, view.handles().count());
    }

    /**
     * A new file always gets read and write permission for its owner, a new folder search
     * permission too, whatever the program asked for: the mode reaches the encrypted file, and a
     * vault keeps no permissions. {@code 0444} (git's objects) broke later writes, and
     * {@code 0200} or {@code 0000} left a file remove protection couldn't read.
     */
    @Test
    @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)
    void newItemsAlwaysGetReadAndWritePermissionForTheirOwner() throws IOException {
        CountingFileSystem view = view();
        Path dir = in(view, tmp);
        Set<java.nio.file.attribute.PosixFilePermission> ownerReadWrite =
                Set.of(java.nio.file.attribute.PosixFilePermission.OWNER_READ, java.nio.file.attribute.PosixFilePermission.OWNER_WRITE);
        int n = 0;
        for (String mode : List.of("r--r--r--", "-w-------", "---------", "rwxr-xr-x")) {
            java.nio.file.attribute.FileAttribute<?> asked = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(mode));
            Path channel = dir.resolve("channel" + n);
            Files.newByteChannel(channel, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), asked).close();
            Path file = dir.resolve("file" + n);
            FileChannel.open(file, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), asked).close();
            Path async = dir.resolve("async" + n);
            java.nio.channels.AsynchronousFileChannel.open(async, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE), null,
                    asked).close();
            for (Path made : List.of(channel, file, async)) {
                Set<java.nio.file.attribute.PosixFilePermission> got = Files.getPosixFilePermissions(tmp.resolve(made.getFileName().toString()));
                assertTrue(got.containsAll(ownerReadWrite), mode + " gave " + PosixFilePermissions.toString(got));
            }
            if (mode.startsWith("rwx")) {
                assertTrue(Files.getPosixFilePermissions(tmp.resolve("file" + n))
                        .contains(java.nio.file.attribute.PosixFilePermission.OWNER_EXECUTE), "what was asked for stays");
            }
            n++;
        }
        Files.createDirectory(dir.resolve("folder"), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("---------")));
        assertTrue(Files.getPosixFilePermissions(tmp.resolve("folder")).containsAll(PosixFilePermissions.fromString("rwx------")));
        Files.writeString(dir.resolve("folder").resolve("inside.txt"), "usable");
        assertEquals(0, view.handles().count());
    }

    /**
     * Over a vault: a file a program made with mode {@code 0000} is still readable in storage, so
     * remove protection can copy it out.
     */
    @Test
    @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)
    void aFileMadeWithoutPermissionsCanStillBeRestored() throws Exception {
        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path vaultDir = tmp.resolve("vault");
        vaults.initialize(vaultDir, "counting view password".toCharArray());
        try (CryptoFileSystem cryptoFs = vaults.authenticate(vaultDir, "counting view password".toCharArray()).fs()) {
            CountingFileSystem view = new CountingFileSystem(cryptoFs);
            Path made = view.getPath("/locked.txt");
            try (SeekableByteChannel channel = Files.newByteChannel(made, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("---------")))) {
                channel.write(ByteBuffer.wrap(DATA));
            }
            Path ciphertext = cryptoFs.getCiphertextPath(cryptoFs.getPath("/locked.txt"));
            assertTrue(Files.getPosixFilePermissions(ciphertext).containsAll(PosixFilePermissions.fromString("rw-------")),
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(ciphertext)));
            Path restored = Files.createDirectory(tmp.resolve("restored"));
            OpContext ctx = new OpContext(1, new java.util.concurrent.atomic.AtomicBoolean(),
                    new Protocol(new java.io.ByteArrayOutputStream()));
            new TreeOps(ctx).copyTree(cryptoFs.getPath("/"), restored, TreeOps.Direction.EXPORT, vaultDir, restored);
            assertArrayEquals(DATA, Files.readAllBytes(restored.resolve("locked.txt")));
        }
    }
}
