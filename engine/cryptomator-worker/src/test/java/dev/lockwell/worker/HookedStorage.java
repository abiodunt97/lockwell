package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.cryptomator.cryptofs.CryptoFileSystemProperties;
import org.cryptomator.cryptofs.CryptoFileSystemProvider;
import org.cryptomator.cryptolib.api.Masterkey;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.nio.file.AccessMode;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryStream;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.nio.file.spi.FileSystemProvider;
import java.security.SecureRandom;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;

/**
 * The default file system with hooks, to act out storage that stalls, fails or writes less than
 * it was asked to. {@link #path} gives a path whose every call goes through the hooks. Test code
 * only.
 */
final class HookedStorage extends FileSystem {

    /** Something that runs on a path and may fail like the storage. */
    @FunctionalInterface
    interface Hook {
        void run(Path path) throws IOException;
    }

    /** Runs before a file is opened, on the thread that opens it. */
    volatile Hook beforeOpen = path -> { };
    /** Gets each file that was opened, and gives the channel to use instead. */
    volatile BiFunction<Path, FileChannel, FileChannel> opened = (path, channel) -> channel;
    /** Runs before a file's or folder's attributes are read. */
    volatile Hook beforeAttributes = path -> { };
    /** Runs before each single change: a file opened for writing, a move, a delete, a new folder. */
    volatile Hook beforeChange = path -> { };
    /** A move that replaces a file deletes it first, like FAT, exFAT and some SMB servers do it. */
    volatile boolean replacesInTwoSteps;
    /**
     * Times like on macOS. A last-modified time before the creation time moves the creation time
     * back to it, and Java sets the last-modified time again whenever it sets the access time.
     */
    volatile boolean timesLikeMacOs;

    private final FileSystem real = FileSystems.getDefault();
    private final Provider provider = new Provider();
    private final CountingFileSystem view = new CountingFileSystem(this);

    /** {@code path}, a path of the default file system, seen through the hooks. */
    Path path(Path path) {
        return view.getPath(path.toString());
    }

    /**
     * Opens the vault in {@code vaultDir}, a folder of the default file system, with every access
     * to its storage going through the hooks. cryptofs's own {@code newFileSystem} turns the path
     * into a URI and back, which would lose them, so this calls what it calls next.
     */
    CryptoFileSystem openVault(Path vaultDir, char[] password) throws Exception {
        MasterkeyFiles keys = new MasterkeyFiles(new SecureRandom());
        try (Masterkey key = keys.load(Files.readAllBytes(vaultDir.resolve(MasterkeyFiles.FILE_NAME)), password)) {
            CryptoFileSystemProperties properties = CryptoFileSystemProperties.cryptoFileSystemProperties()
                    .withKeyLoader(id -> key.copy()).build();
            CryptoFileSystemProvider provider = new CryptoFileSystemProvider();
            Field systems = CryptoFileSystemProvider.class.getDeclaredField("fileSystems");
            systems.setAccessible(true);
            Method create = systems.getType().getDeclaredMethod("create", CryptoFileSystemProvider.class, Path.class,
                    CryptoFileSystemProperties.class);
            create.setAccessible(true);
            return (CryptoFileSystem) create.invoke(systems.get(provider), provider, path(vaultDir), properties);
        }
    }

    /** A channel that passes every call on. Tests override the calls that should act up. */
    static class Forwarding extends FileChannel {
        final FileChannel inner;

        Forwarding(FileChannel inner) {
            this.inner = inner;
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
            return inner.write(src);
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) throws IOException {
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
            inner.truncate(size);
            return this;
        }

        @Override
        public void force(boolean metaData) throws IOException {
            inner.force(metaData);
        }

        @Override
        public long transferTo(long position, long count, WritableByteChannel target) throws IOException {
            return inner.transferTo(position, count, target);
        }

        @Override
        public long transferFrom(ReadableByteChannel src, long position, long count) throws IOException {
            return inner.transferFrom(src, position, count);
        }

        @Override
        public int read(ByteBuffer dst, long position) throws IOException {
            return inner.read(dst, position);
        }

        @Override
        public int write(ByteBuffer src, long position) throws IOException {
            return inner.write(src, position);
        }

        @Override
        public MappedByteBuffer map(MapMode mode, long position, long size) throws IOException {
            return inner.map(mode, position, size);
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
            inner.close();
        }
    }

    @Override
    public FileSystemProvider provider() {
        return provider;
    }

    @Override
    public void close() {
        // The default file system can't be closed.
    }

    @Override
    public boolean isOpen() {
        return true;
    }

    @Override
    public boolean isReadOnly() {
        return false;
    }

    @Override
    public String getSeparator() {
        return real.getSeparator();
    }

    @Override
    public Iterable<Path> getRootDirectories() {
        return real.getRootDirectories();
    }

    @Override
    public Iterable<FileStore> getFileStores() {
        return real.getFileStores();
    }

    @Override
    public Set<String> supportedFileAttributeViews() {
        return real.supportedFileAttributeViews();
    }

    @Override
    public Path getPath(String first, String... more) {
        return real.getPath(first, more);
    }

    @Override
    public PathMatcher getPathMatcher(String syntaxAndPattern) {
        return real.getPathMatcher(syntaxAndPattern);
    }

    @Override
    public UserPrincipalLookupService getUserPrincipalLookupService() {
        return real.getUserPrincipalLookupService();
    }

    @Override
    public WatchService newWatchService() throws IOException {
        return real.newWatchService();
    }

    /** See {@link #timesLikeMacOs}. */
    private record MacTimes(BasicFileAttributeView inner) implements BasicFileAttributeView {
        @Override
        public String name() {
            return inner.name();
        }

        @Override
        public BasicFileAttributes readAttributes() throws IOException {
            return inner.readAttributes();
        }

        @Override
        public void setTimes(FileTime modified, FileTime accessed, FileTime created) throws IOException {
            BasicFileAttributes before = inner.readAttributes();
            FileTime written = modified == null && accessed != null ? before.lastModifiedTime() : modified;
            boolean movesBack = written != null && before.creationTime().compareTo(written) > 0;
            inner.setTimes(written, accessed, created == null && movesBack ? written : created);
        }
    }

    private final class Provider extends FileSystemProvider {
        private final FileSystemProvider inner = real.provider();

        @Override
        public FileChannel newFileChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs) throws IOException {
            beforeOpen.run(path);
            if (options.contains(StandardOpenOption.WRITE)) {
                beforeChange.run(path);
            }
            return opened.apply(path, inner.newFileChannel(path, options, attrs));
        }

        @Override
        public SeekableByteChannel newByteChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs) throws IOException {
            beforeOpen.run(path);
            SeekableByteChannel channel = inner.newByteChannel(path, options, attrs);
            return channel instanceof FileChannel file ? opened.apply(path, file) : channel;
        }

        @Override
        public <A extends BasicFileAttributes> A readAttributes(Path path, Class<A> type, LinkOption... options) throws IOException {
            beforeAttributes.run(path);
            return inner.readAttributes(path, type, options);
        }

        @Override
        public Map<String, Object> readAttributes(Path path, String attributes, LinkOption... options) throws IOException {
            beforeAttributes.run(path);
            return inner.readAttributes(path, attributes, options);
        }

        @Override
        public String getScheme() {
            return inner.getScheme();
        }

        @Override
        public FileSystem newFileSystem(URI uri, Map<String, ?> env) throws IOException {
            return inner.newFileSystem(uri, env);
        }

        @Override
        public FileSystem getFileSystem(URI uri) {
            return inner.getFileSystem(uri);
        }

        @Override
        public Path getPath(URI uri) {
            return inner.getPath(uri);
        }

        @Override
        public DirectoryStream<Path> newDirectoryStream(Path dir, DirectoryStream.Filter<? super Path> filter) throws IOException {
            return inner.newDirectoryStream(dir, filter);
        }

        @Override
        public void createDirectory(Path dir, FileAttribute<?>... attrs) throws IOException {
            beforeChange.run(dir);
            inner.createDirectory(dir, attrs);
        }

        @Override
        public void delete(Path path) throws IOException {
            beforeChange.run(path);
            inner.delete(path);
        }

        @Override
        public boolean deleteIfExists(Path path) throws IOException {
            beforeChange.run(path);
            return inner.deleteIfExists(path);
        }

        @Override
        public void copy(Path source, Path target, CopyOption... options) throws IOException {
            inner.copy(source, target, options);
        }

        @Override
        public void move(Path source, Path target, CopyOption... options) throws IOException {
            if (replacesInTwoSteps && Set.of(options).contains(StandardCopyOption.REPLACE_EXISTING) && inner.exists(target)) {
                delete(target);
            }
            beforeChange.run(target);
            inner.move(source, target, options);
        }

        @Override
        public boolean isSameFile(Path path, Path path2) throws IOException {
            return inner.isSameFile(path, path2);
        }

        @Override
        public boolean isHidden(Path path) throws IOException {
            return inner.isHidden(path);
        }

        @Override
        public FileStore getFileStore(Path path) throws IOException {
            return inner.getFileStore(path);
        }

        @Override
        public void checkAccess(Path path, AccessMode... modes) throws IOException {
            inner.checkAccess(path, modes);
        }

        @Override
        public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
            V view = inner.getFileAttributeView(path, type, options);
            return timesLikeMacOs && type == BasicFileAttributeView.class ? type.cast(new MacTimes((BasicFileAttributeView) view)) : view;
        }

        @Override
        public void setAttribute(Path path, String attribute, Object value, LinkOption... options) throws IOException {
            inner.setAttribute(path, attribute, value, options);
        }
    }
}
