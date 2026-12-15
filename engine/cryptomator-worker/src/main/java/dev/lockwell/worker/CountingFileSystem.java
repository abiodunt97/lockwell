package dev.lockwell.worker;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.AccessMode;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryStream;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.ProviderMismatchException;
import java.nio.file.StandardOpenOption;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.DosFileAttributeView;
import java.nio.file.attribute.DosFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.nio.file.spi.FileSystemProvider;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutorService;

/**
 * A view of another filesystem that counts what is open through it: file channels, byte
 * channels, streams and directory streams (protocol section 4.11). The worker mounts this view
 * of the vault, so {@code unmount} can tell whether a program still has a file open on the
 * mount. fuse-nio-adapter 7.1.0 only reports unsaved changes, not open files.
 *
 * <p>Every call goes to the wrapped filesystem unchanged. Paths of this view wrap the paths of
 * the wrapped filesystem, so that {@code java.nio.file.Files} sends every call here. They're
 * unwrapped before they're passed on, and paths that come back are wrapped again. A path of
 * another filesystem is passed on as it is, so the wrapped filesystem refuses it the way it
 * refuses any foreign path. The provider's own methods refuse it with
 * {@link ProviderMismatchException}.
 *
 * <p>A view can be confined to a folder of the wrapped filesystem (the mount {@code root} of
 * protocol section 4.11). Then nothing outside that folder can be reached through the view:
 * <ul>
 * <li>Every path is normalised and must be the root folder or inside it. Anything else doesn't
 * exist ({@link NoSuchFileException}, {@code false} from {@code exists}, no attribute view).</li>
 * <li>No link is ever followed. Opens, attribute reads and writes, copies, access checks and
 * {@code toRealPath} all act on a link itself ({@link LinkOption#NOFOLLOW_LINKS}). cryptofs
 * resolves a link's target inside the vault, so following one could reach a file outside the
 * root. cryptofs never follows a link in the middle of a path.</li>
 * <li>New links can't be created, and the root folder can't be deleted, moved or replaced.</li>
 * </ul>
 * Counting works the same with and without a root.
 *
 * <p>A read-only view refuses every change with {@link AccessDeniedException}: opening for
 * writing, creating, deleting, moving, copying to, and setting attributes, also through an
 * attribute view. Reading works as usual. The mount provider's own read-only switch isn't relied
 * on: WinFsp's lets everyone read, and the Linux provider has none.
 *
 * <p>A new name that remove protection couldn't restore is refused on every mount
 * ({@link NameGuard}): creating a file or folder, and renaming or copying to a name that isn't
 * there yet.
 *
 * <p>A read-write view can be switched to read-only while it's mounted ({@code setReadOnly},
 * protocol section 4.19, through {@link FailedWrites#refuseChanges}). From then on it refuses the
 * same changes, and handles open from before refuse further writes (see
 * {@link CountingChannels}). A refused change that would have saved data counts as a failed write
 * of its file: an open that truncates or creates a file, and a copy. Other refusals don't count:
 * programs open files for writing without writing, and a refused delete, move, new folder or
 * time change loses no data the program doesn't hear about.
 *
 * <p>A new file or folder always gets read and write permission for its owner (and a folder
 * search permission), whatever mode the program asked for. The mode reaches the encrypted file,
 * and a vault keeps no permissions: {@code 0444} (git's objects) made later opens for writing
 * fail, and {@code 0200} or {@code 0000} left an encrypted file remove protection couldn't read.
 */
final class CountingFileSystem extends FileSystem {

    private final FileSystem delegate;
    private final Provider provider;
    private final OpenHandles handles = new OpenHandles();
    /** Files whose changes failed to reach storage (see {@link CountingChannels}). */
    private final FailedWrites failedWrites;
    /** The folder of the wrapped filesystem this view is confined to, or null for none. */
    private final Path root;
    /** True when nothing may change through this view. */
    private final boolean readOnly;
    /** Refuses new names remove protection couldn't restore. */
    private final NameGuard names;

    CountingFileSystem(FileSystem delegate) {
        this(delegate, null);
    }

    CountingFileSystem(FileSystem delegate, Path root) {
        this(delegate, root, false);
    }

    /**
     * A view confined to {@code root}, an absolute path of {@code delegate}. The wrapped
     * filesystem's own root (or null) means no confinement. With {@code readOnly} nothing can be
     * changed through the view.
     */
    CountingFileSystem(FileSystem delegate, Path root, boolean readOnly) {
        this(delegate, root, readOnly, new FailedWrites());
    }

    /** Like {@link #CountingFileSystem(FileSystem, Path, boolean)}, counting failed writes in {@code failedWrites}. */
    CountingFileSystem(FileSystem delegate, Path root, boolean readOnly, FailedWrites failedWrites) {
        this.readOnly = readOnly;
        this.failedWrites = Objects.requireNonNull(failedWrites);
        this.delegate = Objects.requireNonNull(delegate);
        this.provider = new Provider(this, delegate.provider());
        this.names = new NameGuard(delegate.provider());
        if (root == null) {
            this.root = null;
        } else {
            if (root.getFileSystem() != delegate || !root.isAbsolute()) {
                throw new IllegalArgumentException("root must be an absolute path of the wrapped filesystem");
            }
            Path normal = root.normalize();
            this.root = normal.getParent() == null ? null : normal;
        }
    }

    /** What is open through this view. */
    OpenHandles handles() {
        return handles;
    }

    /** How many files lost changes through this view. */
    long failedWrites() {
        return failedWrites.count();
    }

    /** A new failure count for 1 handle of {@code inner}, a path of the wrapped filesystem. */
    private CountingChannels.FailureCount failureCount(Path inner) {
        return new CountingChannels.FailureCount(failedWrites, fileName(inner));
    }

    /** True if {@code options} open a channel that can change the file. */
    private static boolean writes(Set<? extends OpenOption> options) {
        return options.contains(StandardOpenOption.WRITE) || options.contains(StandardOpenOption.APPEND);
    }

    /** True when nothing can be changed through this view. */
    boolean refusesChanges() {
        return readOnly;
    }

    /**
     * Checks that the view path {@code path} may get its name, without changing anything
     * ({@link NameGuard#check}). {@code source} is the view path a rename moves there, or null.
     */
    void checkNewName(Path path, Path source) throws IOException {
        names.check(inside(path), source == null ? null : inside(source));
    }

    /** True when the view is confined to a folder. */
    boolean confined() {
        return root != null;
    }

    /** True if {@code inner}, a path of the wrapped filesystem, is the root folder or inside it. */
    private boolean within(Path inner) {
        if (root == null) {
            return true;
        }
        Path normal = (inner.isAbsolute() ? inner : inner.toAbsolutePath()).normalize();
        return normal.startsWith(root);
    }

    /** True if {@code inner} is the root folder of a confined view. */
    private boolean isRoot(Path inner) {
        return root != null && (inner.isAbsolute() ? inner : inner.toAbsolutePath()).normalize().equals(root);
    }

    /**
     * The wrapped path for a path of this view that the view can reach.
     * {@link ProviderMismatchException} for a foreign path, {@link NoSuchFileException} for one
     * outside the root. A confined view passes on the normalised absolute path it checked, so the
     * wrapped filesystem acts on exactly that path.
     */
    Path inside(Path path) throws NoSuchFileException {
        Path inner = unwrap(path);
        if (root == null) {
            return inner;
        }
        Path normal = (inner.isAbsolute() ? inner : inner.toAbsolutePath()).normalize();
        if (!normal.startsWith(root)) {
            throw outside();
        }
        return normal;
    }

    /** Like {@link #inside}, but null instead of {@link NoSuchFileException} for a path outside the root. */
    Path insideOrNull(Path path) {
        try {
            return inside(path);
        } catch (NoSuchFileException e) {
            return null;
        }
    }

    private static NoSuchFileException outside() {
        return new NoSuchFileException("item", null, "outside the mount root");
    }

    private static AccessDeniedException refused(String why) {
        return new AccessDeniedException("item", null, why);
    }

    /** Open options that change a file. */
    private static final Set<OpenOption> CHANGING_OPENS = Set.of(StandardOpenOption.WRITE, StandardOpenOption.APPEND,
            StandardOpenOption.CREATE, StandardOpenOption.CREATE_NEW, StandardOpenOption.TRUNCATE_EXISTING,
            StandardOpenOption.DELETE_ON_CLOSE);

    /**
     * {@link AccessDeniedException} in a read-only view, and once the handle was switched to
     * read-only (protocol section 4.19). Nothing is counted: this is for changes that save no
     * data.
     */
    void requireWritable() throws AccessDeniedException {
        if (readOnly) {
            throw refused("the item is open read-only");
        }
        if (failedWrites.refusesChanges()) {
            throw refused("the item was switched to read-only");
        }
    }

    /**
     * {@link #requireWritable} for a change that saves data in {@code inner}, a path of the wrapped
     * filesystem. Refused because of the switch to read-only, it was meant to be saved, so it
     * counts as a failed write of that file.
     */
    void requireWritableSaving(Path inner) throws AccessDeniedException {
        if (!readOnly && failedWrites.refusesChanges()) {
            failedWrites.failed(fileName(inner));
        }
        requireWritable();
    }

    /**
     * {@link #requireWritable} when {@code options} would change the file {@code inner}. After the
     * switch to read-only, an open that would truncate or create the file counts as a failed
     * write. One that only asks for write access doesn't: programs do that without writing.
     */
    void requireWritable(Path inner, Set<? extends OpenOption> options) throws AccessDeniedException {
        boolean changes = false;
        for (OpenOption option : options) {
            changes |= CHANGING_OPENS.contains(option);
        }
        if (!changes) {
            return;
        }
        if (!readOnly && failedWrites.refusesChanges() && savesData(inner, options)) {
            failedWrites.failed(fileName(inner));
        }
        requireWritable();
    }

    /** True if opening {@code inner} with {@code options} would truncate the file or create it. */
    private boolean savesData(Path inner, Set<? extends OpenOption> options) {
        if (options.contains(StandardOpenOption.TRUNCATE_EXISTING) && options.contains(StandardOpenOption.WRITE)) {
            return true;
        }
        if (!NameGuard.creates(options)) {
            return false;
        }
        try {
            return delegate.provider().readAttributesIfExists(inner, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS) == null;
        } catch (IOException | RuntimeException e) {
            // Unknown, so counted: the program may have meant to save a new file.
            return true;
        }
    }

    /** The options an output stream opens with: none means create, truncate and write. */
    private static Set<OpenOption> outputOptions(OpenOption... options) {
        if (options.length == 0) {
            return Set.of(StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
        }
        Set<OpenOption> out = new HashSet<>(Arrays.asList(options));
        out.add(StandardOpenOption.WRITE);
        return out;
    }

    /** How a file is known in the failed writes: its normalised absolute path in the vault. */
    private static String fileName(Path inner) {
        return inner.toAbsolutePath().normalize().toString();
    }

    /** The attribute names that set a new item's permissions. */
    private static final Set<String> PERMISSION_ATTRIBUTES = Set.of("posix:permissions", "unix:permissions");

    /** A permissions attribute with its own name. */
    private record Permissions(String name, Set<PosixFilePermission> value) implements FileAttribute<Set<PosixFilePermission>> {
    }

    /**
     * {@code attrs} for a new item, where a permissions attribute also gets read and write
     * permission for the owner, and search permission for a {@code folder}. Upstream passes the
     * mode a program asked for, and it reaches the encrypted file in storage.
     */
    static FileAttribute<?>[] usable(FileAttribute<?>[] attrs, boolean folder) {
        FileAttribute<?>[] out = attrs.clone();
        for (int i = 0; i < out.length; i++) {
            FileAttribute<?> attr = out[i];
            if (attr != null && PERMISSION_ATTRIBUTES.contains(attr.name()) && attr.value() instanceof Set<?> asked) {
                Set<PosixFilePermission> permissions = EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
                if (folder) {
                    permissions.add(PosixFilePermission.OWNER_EXECUTE);
                }
                for (Object permission : asked) {
                    if (permission instanceof PosixFilePermission p) {
                        permissions.add(p);
                    }
                }
                out[i] = new Permissions(attr.name(), Set.copyOf(permissions));
            }
        }
        return out;
    }

    /**
     * {@code view}, or in a read-only view a proxy of it that refuses every call that changes
     * something: the {@code set...} methods, and {@code write} and {@code delete} of a user defined
     * attribute view.
     */
    @SuppressWarnings("unchecked")
    <V extends FileAttributeView> V readOnlyView(V view, Class<V> type) {
        if (!readOnly && !failedWrites.refusesChanges() || view == null || !type.isInterface()) {
            return view;
        }
        return (V) java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (proxy, method, args) -> {
            String name = method.getName();
            if (name.startsWith("set") || name.equals("write") || name.equals("delete")) {
                requireWritable();
            }
            try {
                return method.invoke(view, args);
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw e.getCause();
            }
        });
    }

    /** {@code options}, plus {@link LinkOption#NOFOLLOW_LINKS} in a confined view. */
    LinkOption[] links(LinkOption... options) {
        if (root == null || Arrays.asList(options).contains(LinkOption.NOFOLLOW_LINKS)) {
            return options;
        }
        LinkOption[] out = Arrays.copyOf(options, options.length + 1);
        out[options.length] = LinkOption.NOFOLLOW_LINKS;
        return out;
    }

    private Set<? extends OpenOption> opens(Set<? extends OpenOption> options) {
        if (root == null || options.contains(LinkOption.NOFOLLOW_LINKS)) {
            return options;
        }
        Set<OpenOption> out = new HashSet<>(options);
        out.add(LinkOption.NOFOLLOW_LINKS);
        return out;
    }

    /**
     * Open options for a stream. An empty list means different things to an input stream (read)
     * and an output stream (create, truncate and write), so for an output stream the defaults are
     * spelt out before the no-follow option is added.
     */
    private OpenOption[] streamOpens(OpenOption[] options, boolean output) {
        if (root == null || Arrays.asList(options).contains(LinkOption.NOFOLLOW_LINKS)) {
            return options;
        }
        if (output && options.length == 0) {
            return new OpenOption[]{StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS};
        }
        OpenOption[] out = Arrays.copyOf(options, options.length + 1);
        out[options.length] = LinkOption.NOFOLLOW_LINKS;
        return out;
    }

    private CopyOption[] copies(CopyOption[] options) {
        if (root == null || Arrays.asList(options).contains(LinkOption.NOFOLLOW_LINKS)) {
            return options;
        }
        CopyOption[] out = Arrays.copyOf(options, options.length + 1);
        out[options.length] = LinkOption.NOFOLLOW_LINKS;
        return out;
    }

    /** {@link Path#toRealPath} of a view path, confined like every other call. */
    Path realPath(Path inner, LinkOption... options) throws IOException {
        if (root == null) {
            return wrap(inner.toRealPath(options));
        }
        Path real = inside(wrap(inner)).toRealPath(links(options));
        if (!within(real)) {
            throw outside();
        }
        return wrap(real);
    }

    Path wrap(Path path) {
        return path == null ? null : new CountingPath(this, path);
    }

    /** The wrapped path for a path of this view. Anything else is returned unchanged. */
    Path unwrapOwn(Path path) {
        if (path instanceof CountingPath p && p.fs == this) {
            return p.delegate;
        }
        return path;
    }

    /** The wrapped path for a path of this view. {@link ProviderMismatchException} for anything else. */
    Path unwrap(Path path) {
        Objects.requireNonNull(path);
        if (path instanceof CountingPath p && p.fs == this) {
            return p.delegate;
        }
        throw new ProviderMismatchException("path doesn't belong to this filesystem view");
    }

    @Override
    public FileSystemProvider provider() {
        return provider;
    }

    @Override
    public void close() throws IOException {
        delegate.close();
    }

    @Override
    public boolean isOpen() {
        return delegate.isOpen();
    }

    @Override
    public boolean isReadOnly() {
        return delegate.isReadOnly();
    }

    @Override
    public String getSeparator() {
        return delegate.getSeparator();
    }

    @Override
    public Iterable<Path> getRootDirectories() {
        List<Path> roots = new ArrayList<>();
        for (Path root : delegate.getRootDirectories()) {
            roots.add(wrap(root));
        }
        return roots;
    }

    @Override
    public Iterable<FileStore> getFileStores() {
        return delegate.getFileStores();
    }

    @Override
    public Set<String> supportedFileAttributeViews() {
        return delegate.supportedFileAttributeViews();
    }

    @Override
    public Path getPath(String first, String... more) {
        return wrap(delegate.getPath(first, more));
    }

    @Override
    public PathMatcher getPathMatcher(String syntaxAndPattern) {
        PathMatcher matcher = delegate.getPathMatcher(syntaxAndPattern);
        return path -> matcher.matches(unwrapOwn(path));
    }

    @Override
    public UserPrincipalLookupService getUserPrincipalLookupService() {
        return delegate.getUserPrincipalLookupService();
    }

    @Override
    public WatchService newWatchService() throws IOException {
        return delegate.newWatchService();
    }

    @Override
    public String toString() {
        return delegate.toString();
    }

    // ------------------------------------------------------------------ paths

    /** A path of the wrapped filesystem, seen through the view. */
    static final class CountingPath implements Path {

        private final CountingFileSystem fs;
        private final Path delegate;

        CountingPath(CountingFileSystem fs, Path delegate) {
            this.fs = fs;
            this.delegate = Objects.requireNonNull(delegate);
        }

        @Override
        public FileSystem getFileSystem() {
            return fs;
        }

        @Override
        public boolean isAbsolute() {
            return delegate.isAbsolute();
        }

        @Override
        public Path getRoot() {
            return fs.wrap(delegate.getRoot());
        }

        @Override
        public Path getFileName() {
            return fs.wrap(delegate.getFileName());
        }

        @Override
        public Path getParent() {
            return fs.wrap(delegate.getParent());
        }

        @Override
        public int getNameCount() {
            return delegate.getNameCount();
        }

        @Override
        public Path getName(int index) {
            return fs.wrap(delegate.getName(index));
        }

        @Override
        public Path subpath(int beginIndex, int endIndex) {
            return fs.wrap(delegate.subpath(beginIndex, endIndex));
        }

        @Override
        public boolean startsWith(Path other) {
            return other instanceof CountingPath p && p.fs == fs && delegate.startsWith(p.delegate);
        }

        @Override
        public boolean endsWith(Path other) {
            return other instanceof CountingPath p && p.fs == fs && delegate.endsWith(p.delegate);
        }

        @Override
        public Path normalize() {
            return fs.wrap(delegate.normalize());
        }

        @Override
        public Path resolve(Path other) {
            return fs.wrap(delegate.resolve(fs.unwrapOwn(other)));
        }

        @Override
        public Path relativize(Path other) {
            return fs.wrap(delegate.relativize(fs.unwrapOwn(other)));
        }

        @Override
        public URI toUri() {
            return delegate.toUri();
        }

        @Override
        public Path toAbsolutePath() {
            return fs.wrap(delegate.toAbsolutePath());
        }

        @Override
        public Path toRealPath(LinkOption... options) throws IOException {
            return fs.realPath(delegate, options);
        }

        @Override
        public WatchKey register(WatchService watcher, WatchEvent.Kind<?>[] events, WatchEvent.Modifier... modifiers)
                throws IOException {
            return delegate.register(watcher, events, modifiers);
        }

        @Override
        public int compareTo(Path other) {
            return delegate.compareTo(fs.unwrapOwn(other));
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof CountingPath p && p.fs == fs && delegate.equals(p.delegate);
        }

        @Override
        public int hashCode() {
            return delegate.hashCode();
        }

        @Override
        public String toString() {
            return delegate.toString();
        }
    }

    // ------------------------------------------------------------------ provider

    /**
     * Opens through the wrapped provider and counts what it opens. A handle counts from just
     * before the open until it's closed, also when its close fails. An open that fails gives
     * its count back at once.
     */
    static final class Provider extends FileSystemProvider {

        private final CountingFileSystem fs;
        private final FileSystemProvider delegate;

        Provider(CountingFileSystem fs, FileSystemProvider delegate) {
            this.fs = fs;
            this.delegate = delegate;
        }

        @Override
        public String getScheme() {
            return delegate.getScheme();
        }

        @Override
        public FileSystem newFileSystem(URI uri, Map<String, ?> env) throws IOException {
            return delegate.newFileSystem(uri, env);
        }

        @Override
        public FileSystem getFileSystem(URI uri) {
            FileSystem found = delegate.getFileSystem(uri);
            return found == fs.delegate ? fs : found;
        }

        @Override
        public Path getPath(URI uri) {
            Path found = delegate.getPath(uri);
            return found.getFileSystem() == fs.delegate ? fs.wrap(found) : found;
        }

        // Everything that opens a handle. A confined view never follows a link.

        @Override
        public SeekableByteChannel newByteChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs)
                throws IOException {
            Path inner = fs.inside(path);
            fs.requireWritable(inner, options);
            Set<? extends OpenOption> opts = fs.opens(options);
            FileAttribute<?>[] usable = usable(attrs, false);
            OpenHandles.Ticket ticket = fs.handles.open();
            SeekableByteChannel channel;
            try {
                channel = NameGuard.creates(options)
                        ? fs.names.creating(inner, null, () -> delegate.newByteChannel(inner, opts, usable))
                        : delegate.newByteChannel(inner, opts, usable);
            } catch (Throwable t) {
                ticket.release();
                throw t;
            }
            boolean writable = writes(options);
            if (channel instanceof FileChannel file) {
                return new CountingChannels.File(file, ticket, writable, fs.failureCount(inner));
            }
            return new CountingChannels.Seekable(channel, ticket, writable ? fs.failureCount(inner) : null);
        }

        @Override
        public FileChannel newFileChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs)
                throws IOException {
            Path inner = fs.inside(path);
            fs.requireWritable(inner, options);
            Set<? extends OpenOption> opts = fs.opens(options);
            FileAttribute<?>[] usable = usable(attrs, false);
            OpenHandles.Ticket ticket = fs.handles.open();
            FileChannel channel;
            try {
                channel = NameGuard.creates(options)
                        ? fs.names.creating(inner, null, () -> delegate.newFileChannel(inner, opts, usable))
                        : delegate.newFileChannel(inner, opts, usable);
            } catch (Throwable t) {
                ticket.release();
                throw t;
            }
            return new CountingChannels.File(channel, ticket, writes(options), fs.failureCount(inner));
        }

        @Override
        public AsynchronousFileChannel newAsynchronousFileChannel(Path path, Set<? extends OpenOption> options,
                                                                  ExecutorService executor, FileAttribute<?>... attrs)
                throws IOException {
            Path inner = fs.inside(path);
            fs.requireWritable(inner, options);
            Set<? extends OpenOption> opts = fs.opens(options);
            FileAttribute<?>[] usable = usable(attrs, false);
            OpenHandles.Ticket ticket = fs.handles.open();
            AsynchronousFileChannel channel;
            try {
                channel = NameGuard.creates(options)
                        ? fs.names.creating(inner, null, () -> delegate.newAsynchronousFileChannel(inner, opts, executor, usable))
                        : delegate.newAsynchronousFileChannel(inner, opts, executor, usable);
            } catch (Throwable t) {
                ticket.release();
                throw t;
            }
            return new CountingChannels.Async(channel, ticket, writes(options) ? fs.failureCount(inner) : null);
        }

        @Override
        public InputStream newInputStream(Path path, OpenOption... options) throws IOException {
            Path inner = fs.inside(path);
            OpenOption[] opts = fs.streamOpens(options, false);
            OpenHandles.Ticket ticket = fs.handles.open();
            InputStream stream;
            try {
                stream = delegate.newInputStream(inner, opts);
            } catch (Throwable t) {
                ticket.release();
                throw t;
            }
            return new CountingChannels.Input(stream, ticket);
        }

        @Override
        public OutputStream newOutputStream(Path path, OpenOption... options) throws IOException {
            Path inner = fs.inside(path);
            fs.requireWritable(inner, outputOptions(options));
            OpenOption[] opts = fs.streamOpens(options, true);
            OpenHandles.Ticket ticket = fs.handles.open();
            OutputStream stream;
            try {
                stream = NameGuard.creates(options)
                        ? fs.names.creating(inner, null, () -> delegate.newOutputStream(inner, opts))
                        : delegate.newOutputStream(inner, opts);
            } catch (Throwable t) {
                ticket.release();
                throw t;
            }
            return new CountingChannels.Output(stream, ticket, fs.failureCount(inner));
        }

        @Override
        public DirectoryStream<Path> newDirectoryStream(Path dir, DirectoryStream.Filter<? super Path> filter)
                throws IOException {
            // cryptofs never follows a link to list a folder, so a link here fails as not a folder.
            Path inner = fs.inside(dir);
            Objects.requireNonNull(filter);
            OpenHandles.Ticket ticket = fs.handles.open();
            DirectoryStream<Path> stream;
            try {
                stream = delegate.newDirectoryStream(inner, entry -> filter.accept(fs.wrap(entry)));
            } catch (Throwable t) {
                ticket.release();
                throw t;
            }
            return new CountingChannels.Directory(stream, fs, ticket);
        }

        // Everything else, passed on with the same confinement.

        @Override
        public void createDirectory(Path dir, FileAttribute<?>... attrs) throws IOException {
            Path inner = fs.inside(dir);
            fs.requireWritable();
            FileAttribute<?>[] usable = usable(attrs, true);
            fs.names.creating(inner, null, () -> {
                delegate.createDirectory(inner, usable);
                return null;
            });
        }

        /**
         * Refused on every mount. Lockwell can't restore a vault that holds a link (remove
         * protection stops with {@link ErrorCode#PATH_UNSAFE}), so a program that makes one, such
         * as a package manager or a version control tool on macOS or Linux, gets an error now
         * instead of a vault that can't be turned back into a folder later.
         */
        @Override
        public void createSymbolicLink(Path link, Path target, FileAttribute<?>... attrs) throws IOException {
            fs.inside(link);
            throw refused("links can't be created on a Lockwell mount");
        }

        @Override
        public void createLink(Path link, Path existing) throws IOException {
            fs.inside(link);
            throw refused("links can't be created on a Lockwell mount");
        }

        @Override
        public void delete(Path path) throws IOException {
            Path inner = fs.inside(path);
            fs.requireWritable();
            if (fs.isRoot(inner)) {
                throw refused("the mount root can't be deleted");
            }
            fs.names.removing(inner, () -> {
                delegate.delete(inner);
                return true;
            });
        }

        @Override
        public boolean deleteIfExists(Path path) throws IOException {
            Path inner = fs.inside(path);
            fs.requireWritable();
            if (fs.isRoot(inner)) {
                throw refused("the mount root can't be deleted");
            }
            return fs.names.removing(inner, () -> delegate.deleteIfExists(inner));
        }

        @Override
        public Path readSymbolicLink(Path link) throws IOException {
            Path target = delegate.readSymbolicLink(fs.inside(link));
            return target.getFileSystem() == fs.delegate ? fs.wrap(target) : target;
        }

        @Override
        public void copy(Path source, Path target, CopyOption... options) throws IOException {
            Path from = fs.inside(source);
            Path to = fs.inside(target);
            fs.requireWritableSaving(to);
            if (fs.isRoot(to)) {
                throw refused("the mount root can't be replaced");
            }
            fs.names.creating(to, null, () -> {
                delegate.copy(from, to, fs.copies(options));
                return null;
            });
        }

        @Override
        public void move(Path source, Path target, CopyOption... options) throws IOException {
            Path from = fs.inside(source);
            Path to = fs.inside(target);
            fs.requireWritable();
            if (fs.isRoot(from) || fs.isRoot(to)) {
                throw refused("the mount root can't be moved or replaced");
            }
            fs.names.creating(to, from, () -> {
                delegate.move(from, to, options);
                return null;
            });
        }

        @Override
        public boolean isSameFile(Path path, Path path2) throws IOException {
            if (!fs.confined()) {
                return delegate.isSameFile(fs.unwrap(path), fs.unwrapOwn(path2));
            }
            Path a = fs.inside(path);
            if (!(path2 instanceof CountingPath other) || other.fs != fs) {
                return false;
            }
            Path b = fs.inside(path2);
            // Without links, and cryptofs has no hard links, 2 different paths are 2 different items.
            delegate.readAttributes(a, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            delegate.readAttributes(b, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return a.toAbsolutePath().normalize().equals(b.toAbsolutePath().normalize());
        }

        @Override
        public boolean isHidden(Path path) throws IOException {
            Path inner = fs.inside(path);
            if (!fs.confined()) {
                return delegate.isHidden(inner);
            }
            DosFileAttributeView view = delegate.getFileAttributeView(inner, DosFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            return view != null && view.readAttributes().isHidden();
        }

        @Override
        public FileStore getFileStore(Path path) throws IOException {
            return delegate.getFileStore(fs.inside(path));
        }

        @Override
        public void checkAccess(Path path, AccessMode... modes) throws IOException {
            Path inner = fs.inside(path);
            if (!fs.confined()) {
                delegate.checkAccess(inner, modes);
                return;
            }
            // The rule of cryptofs 2.12.1 CryptoFileSystemImpl.checkAccess, on the item itself.
            FileStore store = delegate.getFileStore(inner);
            if (store.supportsFileAttributeView(PosixFileAttributeView.class)) {
                Set<PosixFilePermission> permissions =
                        delegate.readAttributes(inner, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS).permissions();
                for (AccessMode mode : modes) {
                    PosixFilePermission needed = switch (mode) {
                        case READ -> PosixFilePermission.OWNER_READ;
                        case WRITE -> PosixFilePermission.OWNER_WRITE;
                        case EXECUTE -> PosixFilePermission.OWNER_EXECUTE;
                    };
                    if (!permissions.contains(needed)) {
                        throw refused("access denied");
                    }
                }
            } else if (store.supportsFileAttributeView(DosFileAttributeView.class)) {
                DosFileAttributes attrs = delegate.readAttributes(inner, DosFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (Arrays.asList(modes).contains(AccessMode.WRITE) && attrs.isReadOnly()) {
                    throw refused("read only file");
                }
            } else {
                delegate.readAttributes(inner, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            }
        }

        @Override
        public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
            Path inner = fs.insideOrNull(path);
            if (inner == null) {
                return null;
            }
            return fs.readOnlyView(delegate.getFileAttributeView(inner, type, fs.links(options)), type);
        }

        @Override
        public <A extends BasicFileAttributes> A readAttributes(Path path, Class<A> type, LinkOption... options)
                throws IOException {
            return delegate.readAttributes(fs.inside(path), type, fs.links(options));
        }

        @Override
        public Map<String, Object> readAttributes(Path path, String attributes, LinkOption... options)
                throws IOException {
            return delegate.readAttributes(fs.inside(path), attributes, fs.links(options));
        }

        @Override
        public <A extends BasicFileAttributes> A readAttributesIfExists(Path path, Class<A> type, LinkOption... options)
                throws IOException {
            Path inner = fs.insideOrNull(path);
            if (inner == null) {
                return null;
            }
            return delegate.readAttributesIfExists(inner, type, fs.links(options));
        }

        @Override
        public boolean exists(Path path, LinkOption... options) {
            Path inner = fs.insideOrNull(path);
            return inner != null && delegate.exists(inner, fs.links(options));
        }

        @Override
        public void setAttribute(Path path, String attribute, Object value, LinkOption... options) throws IOException {
            Path inner = fs.inside(path);
            fs.requireWritable();
            delegate.setAttribute(inner, attribute, value, fs.links(options));
        }
    }
}
