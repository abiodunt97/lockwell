package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.cryptomator.cryptofs.InvalidFileNodeException;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongConsumer;

/**
 * Tree walks for {@code importTree}, {@code exportTree} and {@code listTree} (protocol sections
 * 4.4 to 4.6).
 *
 * <p>Walks never follow links: entries are listed with a directory stream, attributes are read
 * with {@link LinkOption#NOFOLLOW_LINKS}, and anything that is a symbolic link, junction,
 * reparse point or special file stops the walk with {@link ErrorCode#PATH_UNSAFE}. Files are
 * created with {@link StandardOpenOption#CREATE_NEW} only, so nothing is ever overwritten.
 * Copies use bounded 1 MiB buffers. The walk is iterative, so deep trees can't overflow the
 * stack.
 *
 * <p>The walk runs on the request's thread, in the same order as before files were done in
 * parallel: every name in a folder is checked, links are refused and folders are created before
 * anything in the folder is copied. The files it finds are copied or hashed on up to
 * {@link #THREADS} threads at once ({@link Pipeline}), and their entries are still emitted in
 * walk order. When something fails, files that come after it in the walk stop, files before it
 * finish, and the error reported is the first one in walk order: the same error as when the
 * files were done 1 at a time.
 *
 * <p>A walk of a vault can skip what is damaged ({@code skipDamaged}): a file whose content fails
 * its integrity check and a folder whose record can't be read as valid are reported as damaged
 * entries, and the walk goes on. Errors of the storage itself still stop it.
 */
final class TreeOps {

    static final int BUFFER_BYTES = 1024 * 1024;
    /**
     * Files copied or hashed at once. Each costs 1 buffer and 1 open file on each side. A few
     * are enough to keep an SSD busy and to overlap the time each small file waits for its
     * flush and for virus scanners, without making a hard disk seek between many files.
     */
    static final int THREADS = Math.max(1, Math.min(4, Runtime.getRuntime().availableProcessors()));
    /**
     * Entries waiting for an earlier file to finish before they can be emitted in walk order.
     * The walk waits when this many are waiting, which bounds memory on huge trees.
     */
    static final int MAX_PENDING = 4096;
    private static final long PROGRESS_WAIT_MILLIS = 250;
    /**
     * How long a cancelled request waits for file jobs that are stuck in storage. The client gives
     * up on the worker 30 seconds after its cancel, so the answer comes before that.
     */
    static final long STUCK_JOB_WAIT_MILLIS = 20_000;
    /** More than any folder record cryptofs reads ({@code DirectoryIdLoader}). */
    private static final int MAX_FOLDER_RECORD_BYTES = 1000;
    /** As much of a long name's record as cryptofs reads ({@code LongFileNameProvider}). */
    private static final int MAX_LONG_NAME_BYTES = 10 * 1024;
    /**
     * A copy is flushed to storage this often, not only at its end. Nothing is reported during a
     * flush, so one of many GB to a slow disk would look like storage that stopped answering.
     */
    static final long FLUSH_EVERY_BYTES = 256L * 1024 * 1024;
    private static final HexFormat HEX = HexFormat.of();
    private static final AtomicInteger THREAD_IDS = new AtomicInteger();

    private final OpContext ctx;
    /** The sizes encrypted files can have, or null when no vault is read. */
    private final StoredSizes sizes;
    private final boolean skipDamaged;
    private final long stuckJobWaitMillis;
    private final ByteBuffer buffer = ByteBuffer.allocate(BUFFER_BYTES);
    private long files;
    private long dirs;
    private long bytes;
    private long damagedEntries;
    /** A single file copy: an existing destination is DESTINATION_EXISTS, never a name collision. */
    private boolean singleFile;
    /** Whether closing a vault file can move its creation time ({@link #putCreatedBack}). Set in tests. */
    boolean readingMovesCreated = MountProviders.Os.current() == MountProviders.Os.MAC;

    /** For a copy into a vault. */
    TreeOps(OpContext ctx) {
        this(ctx, null, false);
    }

    /**
     * For a walk or a copy out of a vault whose encrypted files can have {@code sizes}. With
     * {@code skipDamaged} damaged entries are reported as such and left out.
     */
    TreeOps(OpContext ctx, StoredSizes sizes, boolean skipDamaged) {
        this(ctx, sizes, skipDamaged, STUCK_JOB_WAIT_MILLIS);
    }

    /** {@code stuckJobWaitMillis} is {@link #STUCK_JOB_WAIT_MILLIS}, or less in tests. */
    TreeOps(OpContext ctx, StoredSizes sizes, boolean skipDamaged, long stuckJobWaitMillis) {
        this.ctx = ctx;
        this.sizes = sizes;
        this.skipDamaged = skipDamaged;
        this.stuckJobWaitMillis = stuckJobWaitMillis;
    }

    /** Which way a copy goes. Decides how errors are classified. */
    enum Direction { IMPORT, EXPORT }

    /** A folder the walk is in. {@code times} is null for the root, whose times are left alone. */
    private record Frame(Path src, Path dst, String rel, Times times, Iterator<Child> children) {
    }

    /** An entry of a folder. {@code damagedFolder} for one that no listing shows (skipDamaged only). */
    private record Child(String sourceName, String nfcName, boolean damagedFolder) {
        Child(String sourceName, String nfcName) {
            this(sourceName, nfcName, false);
        }
    }

    /** The times a copy keeps. */
    record Times(FileTime modified, FileTime created) {
        static Times of(BasicFileAttributes attrs) {
            return new Times(attrs.lastModifiedTime(), attrs.creationTime());
        }
    }

    /** What a file job found: the bytes it read and their SHA-256, or {@link #DAMAGED}. */
    private record FileResult(long size, String sha256) {
        static final FileResult DAMAGED = new FileResult(0, null);

        boolean damaged() {
            return sha256 == null;
        }
    }

    /** Stops a file's copy or hash: cancellation, or an error at an earlier entry of the walk. */
    @FunctionalInterface
    private interface Check {
        void check() throws WorkerException;
    }

    /** One file's copy or hash, run on a {@link Pipeline} thread with that thread's buffer. */
    @FunctionalInterface
    private interface FileJob {
        FileResult run(ByteBuffer buffer, LongConsumer read, Check check) throws WorkerException;
    }

    /**
     * Copies the tree under {@code srcRoot} into the existing empty directory {@code dstRoot}.
     * {@code srcProbe} and {@code dstProbe} are paths used to tell lost storage from other errors.
     */
    Map<String, Object> copyTree(Path srcRoot, Path dstRoot, Direction direction, Path srcProbe, Path dstProbe)
            throws WorkerException {
        Errors.Step readStep = direction == Direction.IMPORT ? Errors.Step.READ_SOURCE : Errors.Step.READ_VAULT;
        try (Pipeline pipeline = new Pipeline()) {
            try {
                walkCopy(pipeline, srcRoot, dstRoot, direction, readStep, srcProbe, dstProbe);
            } catch (WorkerException e) {
                // Files before the entry the walk stopped at finish first. One of them failing
                // is the earlier error, and finish() throws it instead.
                pipeline.finish();
                throw e;
            }
            pipeline.finish();
            return totals();
        }
    }

    private void walkCopy(Pipeline pipeline, Path srcRoot, Path dstRoot, Direction direction,
                          Errors.Step readStep, Path srcProbe, Path dstProbe) throws WorkerException {
        Deque<Frame> stack = new ArrayDeque<>();
        stack.push(new Frame(srcRoot, dstRoot, "", null, listChildren(srcRoot, readStep, srcProbe, "")));
        while (!stack.isEmpty() && !pipeline.failed()) {
            Frame frame = stack.peek();
            if (!frame.children().hasNext()) {
                stack.pop();
                if (frame.times() != null) {
                    pipeline.folderDone(frame.dst(), frame.rel(), frame.times(), dstProbe);
                }
                continue;
            }
            ctx.checkCancelled();
            Child child = frame.children().next();
            String rel = frame.rel().isEmpty() ? child.nfcName() : frame.rel() + "/" + child.nfcName();
            try {
                if (child.damagedFolder()) {
                    damagedNode(pipeline, rel, "dir");
                    continue;
                }
                Path src = resolve(frame.src(), child.sourceName());
                Path dst = resolve(frame.dst(), child.nfcName());
                BasicFileAttributes attrs = attributesUnlessDamaged(src, readStep, srcProbe);
                if (attrs == null) {
                    damagedNode(pipeline, rel, kindOfDamaged(src));
                    continue;
                }
                if (Fs.isLinkOrSpecial(attrs)) {
                    throw linkRefused();
                }
                Times times = Times.of(attrs);
                if (attrs.isDirectory()) {
                    createDirectory(dst, direction, dstProbe);
                    dirs++;
                    pipeline.entry(rel, "dir", null, times.modified());
                    stack.push(new Frame(src, dst, rel, times, listChildren(src, readStep, srcProbe, rel)));
                } else {
                    pipeline.file(rel, times.modified(), (buf, read, check) -> {
                        try {
                            MessageDigest md = MasterkeyFiles.sha256();
                            long size = copyFile(src, dst, times, md, direction, readStep, srcProbe, dstProbe, buf, read, check);
                            setTimes(dst, times, dstProbe);
                            return new FileResult(size, HEX.formatHex(md.digest()));
                        } catch (WorkerException e) {
                            if (!isSkippedDamage(e)) {
                                throw named(e, rel);
                            }
                            discardDamaged(dst, rel, dstProbe);
                            return FileResult.DAMAGED;
                        }
                    });
                }
            } catch (WorkerException e) {
                throw pipeline.reported(e) ? e : named(e, rel);
            }
        }
    }

    /**
     * Copies one regular file for {@code importFile} or {@code exportFile} (protocol sections
     * 4.14 and 4.15) and reports it as one entry with the vault path {@code rel}. {@code dst}
     * must not exist: it's created with {@link StandardOpenOption#CREATE_NEW}, and an existing
     * item there is {@link ErrorCode#DESTINATION_EXISTS}. The source is opened without following
     * links. {@code times} are applied to the copy.
     */
    Map<String, Object> copyOneFile(Path src, Path dst, String rel, Times times, Direction direction,
                                    Path srcProbe, Path dstProbe) throws WorkerException {
        Errors.Step readStep = direction == Direction.IMPORT ? Errors.Step.READ_SOURCE : Errors.Step.READ_VAULT;
        singleFile = true;
        try {
            ctx.checkCancelled();
            MessageDigest md = MasterkeyFiles.sha256();
            long[] done = {0};
            long size = copyFile(src, dst, times, md, direction, readStep, srcProbe, dstProbe, buffer, n -> {
                done[0] += n;
                ctx.progress(files, bytes + done[0]);
            }, ctx::checkCancelled);
            setTimes(dst, times, dstProbe);
            files++;
            bytes += size;
            emitEntry(rel, "file", size, times.modified(), HEX.formatHex(md.digest()), false);
            ctx.progress(files, bytes);
            return totals();
        } finally {
            wipeBuffer();
        }
    }

    /** Walks a vault's cleartext view and reports every entry (protocol section 4.5). */
    Map<String, Object> listTree(Path vaultRoot, boolean hashes, Path probe) throws WorkerException {
        try (Pipeline pipeline = new Pipeline()) {
            try {
                walkList(pipeline, vaultRoot, hashes, probe);
            } catch (WorkerException e) {
                pipeline.finish();
                throw e;
            }
            pipeline.finish();
            return totals();
        } finally {
            wipeBuffer();
        }
    }

    private void walkList(Pipeline pipeline, Path vaultRoot, boolean hashes, Path probe) throws WorkerException {
        Deque<Frame> stack = new ArrayDeque<>();
        stack.push(new Frame(vaultRoot, null, "", null, listNames(vaultRoot, probe, "")));
        while (!stack.isEmpty() && !pipeline.failed()) {
            Frame frame = stack.peek();
            if (!frame.children().hasNext()) {
                stack.pop();
                continue;
            }
            ctx.checkCancelled();
            Child child = frame.children().next();
            String rel = frame.rel().isEmpty() ? child.nfcName() : frame.rel() + "/" + child.nfcName();
            try {
                if (child.damagedFolder()) {
                    damagedNode(pipeline, rel, "dir");
                    continue;
                }
                Path path = resolve(frame.src(), child.sourceName());
                BasicFileAttributes attrs = attributesUnlessDamaged(path, Errors.Step.READ_VAULT, probe);
                if (attrs == null) {
                    damagedNode(pipeline, rel, kindOfDamaged(path));
                } else if (attrs.isSymbolicLink()) {
                    pipeline.entry(rel, "symlink", null, attrs.lastModifiedTime());
                } else if (attrs.isDirectory()) {
                    dirs++;
                    pipeline.entry(rel, "dir", null, attrs.lastModifiedTime());
                    stack.push(new Frame(path, null, rel, null, listNames(path, probe, rel)));
                } else if (attrs.isRegularFile()) {
                    if (hashes) {
                        pipeline.file(rel, attrs.lastModifiedTime(), (buf, read, check) -> {
                            try {
                                MessageDigest md = MasterkeyFiles.sha256();
                                long size = hashFile(path, Times.of(attrs), md, probe, buf, read, check);
                                return new FileResult(size, HEX.formatHex(md.digest()));
                            } catch (WorkerException e) {
                                if (!isSkippedDamage(e)) {
                                    throw named(e, rel);
                                }
                                return FileResult.DAMAGED;
                            }
                        });
                    } else {
                        pipeline.entry(rel, "file", attrs.size(), attrs.lastModifiedTime());
                    }
                } else {
                    throw linkRefused();
                }
            } catch (WorkerException e) {
                throw pipeline.reported(e) ? e : named(e, rel);
            }
        }
    }

    /** True for damage that this walk reports and goes on from. */
    private boolean isSkippedDamage(WorkerException e) {
        return skipDamaged && e.code() == ErrorCode.VERIFICATION_FAILED;
    }

    /** Reports an item whose record is damaged. Nothing in it is listed. */
    private void damagedNode(Pipeline pipeline, String rel, String kind) throws WorkerException {
        if (kind.equals("dir")) {
            dirs++;
        }
        pipeline.damaged(rel, kind);
    }

    /**
     * Removes what was written of a damaged file. Only this walk can have made it: it's created
     * with {@link StandardOpenOption#CREATE_NEW}, and damage in a file's content is found by
     * reading it, so after that.
     */
    private static void discardDamaged(Path dst, String rel, Path probe) throws WorkerException {
        try {
            Files.deleteIfExists(dst);
        } catch (IOException e) {
            throw named(Errors.io(e, Errors.Step.WRITE, probe, "removing the part of a damaged file that was written"), rel);
        }
    }

    /**
     * The attributes of {@code path}, or null when this walk skips damage and the item lost the
     * record that says what it is.
     */
    private BasicFileAttributes attributesUnlessDamaged(Path path, Errors.Step step, Path probe) throws WorkerException {
        try {
            return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            if (skipDamaged && e instanceof InvalidFileNodeException) {
                return null;
            }
            throw Errors.io(e, step, probe, "reading attributes");
        }
    }

    /**
     * What an item that lost its record most likely was. A long-named item is stored in a
     * {@code .c9s} folder whatever it is, and most of those are files. Anything else that is a
     * folder in the storage was a folder.
     */
    private static String kindOfDamaged(Path path) {
        try {
            Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (InvalidFileNodeException e) {
            return String.valueOf(e.getReason()).contains(".c9s:") ? "file" : "dir";
        } catch (IOException e) {
            // It's only a guess either way.
        }
        return "dir";
    }

    /**
     * The folders directly in {@code dir}, the folder at {@code rel}, that no listing shows:
     * cryptofs leaves out a folder whose record ({@code dir.c9r}) it can't read as valid or that
     * points to no content folder. {@code listed} is what the listing showed. Only looked for when
     * this walk skips damage, and names are only read when the storage holds more items than the
     * listing showed. An item whose own name can't be read has no path to report.
     * {@code auditVault} counts those.
     */
    private List<Child> damagedFolders(Path dir, List<String> listed, Path probe, String rel) throws WorkerException {
        if (!skipDamaged || !(dir.getFileSystem() instanceof CryptoFileSystem vault)) {
            return List.of();
        }
        List<Path> stored = new ArrayList<>();
        try (DirectoryStream<Path> nodes = Files.newDirectoryStream(vault.getCiphertextPath(dir), VaultAudit::isItem)) {
            nodes.forEach(stored::add);
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, probe, "listing the vault's storage");
        } catch (java.nio.file.DirectoryIteratorException e) {
            throw Errors.io(e.getCause(), Errors.Step.READ_VAULT, probe, "listing the vault's storage");
        }
        if (stored.size() <= listed.size()) {
            return List.of();
        }
        Set<String> shown = new HashSet<>();
        for (String name : listed) {
            shown.add(Names.nfc(name));
        }
        List<Child> damaged = new ArrayList<>();
        for (Path node : stored) {
            ctx.checkCancelled();
            Path record = node.resolve("dir.c9r");
            String name = null;
            try {
                Optional<BasicFileAttributes> attrs = Fs.attributes(record);
                if (attrs.isPresent() && attrs.get().isRegularFile()) {
                    name = cleartextName(vault, node, probe);
                }
                if (name == null || Names.reportProblem(Names.nfc(name)) != null || !shown.add(Names.nfc(name))) {
                    continue;
                }
                // A record that storage can't read is an error of the storage, not damage.
                Optional<byte[]> id = Fs.readSmallFile(record, MAX_FOLDER_RECORD_BYTES);
                if (id.isPresent() && id.get().length > 0 && Fs.attributes(dir.resolve(name)).isPresent()) {
                    // Nothing wrong with it: a program on the mount made it after the listing.
                    continue;
                }
            } catch (Fs.TooLargeException | Fs.NotRegularFileException e) {
                // Not a valid record: damaged.
            } catch (IOException e) {
                WorkerException error = Errors.io(e, Errors.Step.READ_VAULT, probe, "reading a folder's record");
                throw name == null ? error : named(error, rel, Names.nfc(name));
            }
            damaged.add(new Child(name, Names.nfc(name), true));
        }
        return damaged;
    }

    /** The name of a stored item, or null when it can't be read. Storage that went away is an error. */
    static String cleartextName(CryptoFileSystem vault, Path node, Path probe) throws IOException {
        try {
            if (!node.getFileName().toString().endsWith(".c9s")) {
                return vault.getCleartextName(node);
            }
            // cryptofs 2.12.1 can't name a .c9s item: it takes the stored long name with its .c9r
            // ending. The same item under its long name works, and it needn't exist.
            Optional<byte[]> longName = Fs.readSmallFile(node.resolve("name.c9s"), MAX_LONG_NAME_BYTES);
            return longName.isEmpty() ? null
                    : vault.getCleartextName(node.resolveSibling(new String(longName.get(), StandardCharsets.UTF_8)));
        } catch (Fs.TooLargeException | Fs.NotRegularFileException e) {
            return null;
        } catch (IOException e) {
            if (e instanceof java.nio.file.AccessDeniedException || !Errors.reachable(probe)) {
                throw e;
            }
            return null;
        } catch (RuntimeException e) {
            // A vault made by an older client can lack the backup of the folder's ID.
            return null;
        }
    }

    /** True if {@code dir} has no entries. */
    static boolean isEmptyDirectory(Path dir) throws IOException {
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            return !ds.iterator().hasNext();
        }
    }

    private Map<String, Object> totals() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("files", files);
        result.put("dirs", dirs);
        result.put("bytes", bytes);
        if (damagedEntries > 0) {
            result.put("damagedEntries", damagedEntries);
        }
        return result;
    }

    /**
     * Lists, sorts and checks the names of {@code dir}, the folder at {@code rel}, for a copy. A
     * name that isn't portable, or the second of 2 names that differ only in letter case or
     * Unicode form (either key of {@link Names}), is {@link ErrorCode#PATH_UNSAFE} with that
     * entry's path, if the path grammar can carry it.
     */
    private Iterator<Child> listChildren(Path dir, Errors.Step readStep, Path probe, String rel) throws WorkerException {
        List<String> names = readNames(dir, readStep, probe);
        List<Child> children = new ArrayList<>(names.size());
        Set<String> keys = new HashSet<>();
        Set<String> folds = new HashSet<>();
        for (String name : names) {
            String nfc = Names.nfc(name);
            String problem = Names.problem(nfc);
            if (problem != null) {
                throw named(new WorkerException(ErrorCode.PATH_UNSAFE, problem), rel, nfc);
            }
            boolean newKey = keys.add(Names.collisionKey(nfc));
            boolean newFold = folds.add(Names.foldKey(nfc));
            if (!newKey || !newFold) {
                throw named(new WorkerException(ErrorCode.PATH_UNSAFE,
                        "two names in one folder differ only in letter case or Unicode form"), rel, nfc);
            }
            children.add(new Child(name, nfc));
        }
        return withDamaged(children, damagedFolders(dir, names, probe, rel));
    }

    /** {@code children} with {@code damaged} among them, in walk order. */
    private static Iterator<Child> withDamaged(List<Child> children, List<Child> damaged) {
        if (!damaged.isEmpty()) {
            children.addAll(damaged);
            children.sort(Comparator.comparing(Child::sourceName));
        }
        return children.iterator();
    }

    /**
     * {@code e} about the entry {@code name} in the folder at {@code rel}. A name the path
     * grammar can't carry (a control character) names its folder instead, or nothing in the root.
     */
    private static WorkerException named(WorkerException e, String rel, String name) {
        if (Names.reportProblem(name) == null) {
            return e.at(rel.isEmpty() ? name : rel + "/" + name);
        }
        return rel.isEmpty() ? e : e.at(rel);
    }

    /**
     * {@code e} about the entry at {@code rel}, the entry the walk stopped at, unless it's about
     * an entry already or it's {@link ErrorCode#CANCELLED}. So the user knows which item to
     * rename, move or delete, and which file couldn't be read or written: an encrypted file
     * whose permissions don't let Lockwell read it, for example, or one that fails its integrity
     * check. The names in {@code rel} passed the portable name rule, so the path grammar can
     * carry it.
     */
    private static WorkerException named(WorkerException e, String rel) {
        return e.code() != ErrorCode.CANCELLED && e.path() == null && !rel.isEmpty() ? e.at(rel) : e;
    }

    /**
     * Lists and sorts a vault directory's names for reporting. Names are reported in NFC. A vault
     * made by another client can hold names that the path grammar of protocol section 3 can't
     * carry (a newline is valid on Linux, for example). Those stop the walk with
     * {@link ErrorCode#PATH_UNSAFE} before anything in the folder is reported, the same answer
     * {@code exportTree} gives for them.
     */
    private Iterator<Child> listNames(Path dir, Path probe, String rel) throws WorkerException {
        List<String> names = readNames(dir, Errors.Step.READ_VAULT, probe);
        List<Child> children = new ArrayList<>(names.size());
        for (String name : names) {
            String nfc = Names.nfc(name);
            String problem = Names.reportProblem(nfc);
            if (problem != null) {
                throw new WorkerException(ErrorCode.PATH_UNSAFE, problem);
            }
            children.add(new Child(name, nfc));
        }
        return withDamaged(children, damagedFolders(dir, names, probe, rel));
    }

    private static List<String> readNames(Path dir, Errors.Step step, Path probe) throws WorkerException {
        List<String> names = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            for (Path entry : ds) {
                Path fileName = entry.getFileName();
                if (fileName == null) {
                    throw new WorkerException(ErrorCode.PATH_UNSAFE, "unexpected directory entry");
                }
                names.add(fileName.toString());
            }
        } catch (IOException e) {
            throw Errors.io(e, step, probe, "listing a folder");
        } catch (java.nio.file.DirectoryIteratorException e) {
            throw Errors.io(e.getCause(), step, probe, "listing a folder");
        }
        Collections.sort(names);
        return names;
    }

    private static Path resolve(Path dir, String name) throws WorkerException {
        try {
            Path child = dir.resolve(name);
            if (!dir.equals(child.getParent())) {
                throw new WorkerException(ErrorCode.PATH_UNSAFE, "a name can't be used as a path component");
            }
            return child;
        } catch (InvalidPathException e) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "a name isn't valid on this platform");
        }
    }

    private static void createDirectory(Path dst, Direction direction, Path probe) throws WorkerException {
        try {
            Files.createDirectory(dst);
        } catch (FileAlreadyExistsException e) {
            // The destination tree is new and empty, so this is a name collision or a concurrent writer.
            throw new WorkerException(direction == Direction.EXPORT ? ErrorCode.PATH_UNSAFE : ErrorCode.DESTINATION_EXISTS,
                    "an item with the same name already exists in the destination");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, probe, "creating a folder");
        }
    }

    /**
     * Copies {@code src} to the new file {@code dst} through {@code buffer}, feeding every byte
     * read to {@code md}, and forces the copy to storage. {@code read} is told each chunk's size
     * for progress. {@code check} runs before {@code dst} is created and before every read, so a
     * job that comes back from stuck storage after its request was answered changes nothing more.
     * {@code times} are the source's, for {@link #putCreatedBack}.
     */
    private long copyFile(Path src, Path dst, Times times, MessageDigest md, Direction direction, Errors.Step readStep,
                          Path srcProbe, Path dstProbe, ByteBuffer buffer, LongConsumer read, Check check)
            throws WorkerException {
        long total = 0;
        long sinceFlush = 0;
        try (SeekableByteChannel in = openForRead(src, readStep, srcProbe);
             FileChannel out = openNew(dst, direction, dstProbe, check)) {
            while (true) {
                check.check();
                buffer.clear();
                int n;
                try {
                    n = in.read(buffer);
                } catch (IOException e) {
                    throw Errors.io(e, readStep, srcProbe, "reading a file");
                }
                if (n < 0) {
                    break;
                }
                if (n == 0) {
                    continue;
                }
                buffer.flip();
                md.update(buffer.array(), 0, n);
                try {
                    while (buffer.hasRemaining()) {
                        out.write(buffer);
                    }
                    sinceFlush += n;
                    if (sinceFlush >= FLUSH_EVERY_BYTES) {
                        sinceFlush = 0;
                        out.force(false);
                    }
                } catch (IOException e) {
                    throw Errors.io(e, Errors.Step.WRITE, dstProbe, "writing a file");
                }
                total += n;
                read.accept(n);
            }
            if (total == 0) {
                requireStoredEmpty(src, srcProbe);
            }
            try {
                out.force(true);
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.WRITE, dstProbe, "flushing a file");
            }
        } catch (IOException e) {
            // Thrown by close(). For the vault side this is where buffered ciphertext is written.
            throw Errors.io(e, Errors.Step.WRITE, dstProbe, "closing a file");
        } finally {
            if (direction == Direction.EXPORT) {
                putCreatedBack(src, times);
            }
        }
        return total;
    }

    private long hashFile(Path path, Times times, MessageDigest md, Path probe, ByteBuffer buffer, LongConsumer read,
                          Check check) throws WorkerException {
        long total = 0;
        try (SeekableByteChannel in = openForRead(path, Errors.Step.READ_VAULT, probe)) {
            while (true) {
                check.check();
                buffer.clear();
                int n = in.read(buffer);
                if (n < 0) {
                    break;
                }
                md.update(buffer.array(), 0, n);
                total += n;
                read.accept(n);
            }
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, probe, "reading a file");
        } finally {
            putCreatedBack(path, times);
        }
        if (total == 0) {
            requireStoredEmpty(path, probe);
        }
        return total;
    }

    /**
     * Checks that a vault file that reads as empty is stored as an empty one: cryptofs also reads a
     * file as empty when its stored size can't exist ({@link StoredSizes}).
     * {@link ErrorCode#VERIFICATION_FAILED} if not. Nothing at all is stored yet while a program
     * on the mount has a new file open.
     */
    private void requireStoredEmpty(Path file, Path probe) throws WorkerException {
        if (sizes == null || !(file.getFileSystem() instanceof CryptoFileSystem vault)) {
            return;
        }
        long stored;
        try {
            stored = Files.size(vault.getCiphertextPath(file));
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, probe, "checking an empty file");
        }
        if (stored != 0 && !sizes.possible(stored)) {
            throw new WorkerException(ErrorCode.VERIFICATION_FAILED, "reading a file: the encrypted file was cut short");
        }
    }

    private static SeekableByteChannel openForRead(Path path, Errors.Step step, Path probe) throws WorkerException {
        try {
            return Files.newByteChannel(path, Set.<OpenOption>of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS));
        } catch (UnsupportedOperationException e) {
            // cryptofs refuses NOFOLLOW_LINKS on a symbolic link this way.
            throw linkRefused();
        } catch (IOException e) {
            if (Errors.hasCause(e, java.nio.file.FileSystemLoopException.class)) {
                throw linkRefused();
            }
            throw Errors.io(e, step, probe, "opening a file");
        }
    }

    private FileChannel openNew(Path path, Direction direction, Path probe, Check check) throws WorkerException {
        check.check();
        try {
            return FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } catch (FileAlreadyExistsException e) {
            boolean collision = direction == Direction.EXPORT && !singleFile;
            throw new WorkerException(collision ? ErrorCode.PATH_UNSAFE : ErrorCode.DESTINATION_EXISTS,
                    "an item with the same name already exists in the destination");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, probe, "creating a file");
        }
    }

    /**
     * Sets the last-modified and creation time of {@code path} itself.
     * {@code Files.setLastModifiedTime} follows links, so a link swapped in after the item was
     * created would redirect the change to its target. The attribute view with
     * {@link LinkOption#NOFOLLOW_LINKS} never does.
     *
     * <p>Only the last-modified time must be kept. The creation time is best effort: Linux can't
     * set one, and neither can some file systems. If both can't be set together, the
     * last-modified time is set alone, and only that failing is an error.
     */
    static void setTimes(Path path, Times times, Path probe) throws WorkerException {
        try {
            BasicFileAttributeView view = Files.getFileAttributeView(path, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (view == null) {
                throw new WorkerException(ErrorCode.UNSUPPORTED_FS, "setting a modification time isn't supported");
            }
            try {
                view.setTimes(times.modified(), null, times.created());
            } catch (IOException | RuntimeException e) {
                view.setTimes(times.modified(), null, null);
            }
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, probe, "setting a modification time");
        }
    }

    /**
     * macOS: gives a vault file that was just read the creation time back that it had before.
     * When cryptofs closes a file, it sets the encrypted file's access time, and Java sets the
     * last-modified time again with it. macOS then moves a creation time that is later than that
     * back to it. A copied or downloaded file has such times, so without this it would lose its
     * creation date to the check that follows every protect. Best effort, like the creation time
     * in {@link #setTimes}.
     */
    private void putCreatedBack(Path vaultFile, Times times) {
        if (!readingMovesCreated || times.created().compareTo(times.modified()) <= 0) {
            return;
        }
        try {
            BasicFileAttributeView view = Files.getFileAttributeView(vaultFile, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (view != null) {
                view.setTimes(null, null, times.created());
            }
        } catch (IOException | RuntimeException e) {
            // Only the date is lost.
        }
    }

    private void emitEntry(String rel, String kind, Long size, FileTime mtime, String sha256, boolean damaged) {
        Optional<Long> mtimeMs = mtime == null ? Optional.empty() : Optional.of(mtime.toMillis());
        ctx.event("entry", g -> {
            g.writeStringField("path", rel);
            g.writeStringField("kind", kind);
            if (size != null) {
                g.writeNumberField("size", size);
            }
            if (mtimeMs.isPresent()) {
                g.writeNumberField("mtimeMs", mtimeMs.get());
            }
            if (sha256 != null) {
                g.writeStringField("sha256", sha256);
            }
            if (damaged) {
                g.writeBooleanField("damaged", true);
            }
        });
    }

    private static WorkerException linkRefused() {
        return new WorkerException(ErrorCode.PATH_UNSAFE, "links, junctions, reparse points and special files aren't supported");
    }

    private void wipeBuffer() {
        Arrays.fill(buffer.array(), (byte) 0);
    }

    /** Thrown inside a file job that comes after a failed entry: its result is never used. */
    private static final class Skipped extends RuntimeException {
        Skipped() {
            super("skipped after an earlier entry failed", null, false, false);
        }
    }

    private static final Skipped SKIPPED = new Skipped();

    /**
     * An entry of the walk, in walk order. {@code result} is null for an entry that's ready now.
     * A slot with {@code done} is no entry: it's the place in the walk where a folder's contents
     * end.
     */
    private record Slot(String rel, String kind, Long size, FileTime mtime, Future<FileResult> result, boolean damaged,
                        FolderDone done) {
    }

    /** The times to give a copied folder once everything in it is written. */
    private record FolderDone(Path dst, Times times, Path probe) {
    }

    /**
     * Runs the file jobs of 1 walk on up to {@link #THREADS} threads and emits every entry of
     * the walk in walk order. Only the walk's own thread calls its methods, so events and
     * progress are written from that thread only. The jobs share nothing but the counters, the
     * buffers they take turns with and the position of the first failure.
     *
     * <p>Closing it stops whatever still runs, waits for every job to end, and wipes the
     * buffers, which held file contents. So no job touches a file after the request answers. The
     * 1 exception is a cancelled request with a job that storage doesn't answer: it's given up on
     * after {@link #stuckJobWaitMillis}. Such a job ends once storage answers it, and wipes its
     * own buffer then.
     */
    private final class Pipeline implements AutoCloseable {
        private ExecutorService pool;
        private BlockingQueue<ByteBuffer> buffers;
        private final Deque<Slot> slots = new ArrayDeque<>();
        /** The walk position of the first file job that failed. Jobs after it stop. */
        private final AtomicLong failedAt = new AtomicLong(Long.MAX_VALUE);
        private final AtomicLong filesDone = new AtomicLong();
        private final AtomicLong bytesRead = new AtomicLong();
        private long next;
        /** The error {@link #drain} has thrown: a file job's, or a folder time that can't be set. */
        private Throwable thrown;
        private volatile boolean closed;

        /** True once a file job failed: the walk stops there, and {@link #finish} throws. */
        boolean failed() {
            return failedAt.get() != Long.MAX_VALUE;
        }

        /** True if {@code e} is an error that this pipeline threw already. */
        boolean reported(Throwable e) {
            return thrown == e;
        }

        /** An entry that's ready now: a folder, a link, or a file listed without its hash. */
        void entry(String rel, String kind, Long size, FileTime mtime) throws WorkerException {
            add(new Slot(rel, kind, size, mtime, null, false, null));
        }

        /** A damaged item that is left out. */
        void damaged(String rel, String kind) throws WorkerException {
            add(new Slot(rel, kind, kind.equals("file") ? 0L : null, null, null, true, null));
        }

        /**
         * The walk has left the folder copied to {@code dst}. Its times are set once everything in
         * it is written, because creating an item in a folder changes the folder's time. All of
         * that comes earlier in the walk, so it's done when this reaches the head, and nothing
         * about the folder is kept after that.
         */
        void folderDone(Path dst, String rel, Times times, Path probe) throws WorkerException {
            add(new Slot(rel, "dir", null, null, null, false, new FolderDone(dst, times, probe)));
        }

        /** A file whose size and hash {@code job} works out on another thread. */
        void file(String rel, FileTime mtime, FileJob job) throws WorkerException {
            makeRoom();
            if (pool == null) {
                start();
            }
            long position = next++;
            Future<FileResult> result = pool.submit(() -> run(position, job));
            slots.add(new Slot(rel, "file", null, mtime, result, false, null));
            drain();
        }

        private void add(Slot slot) throws WorkerException {
            makeRoom();
            next++;
            slots.add(slot);
            drain();
        }

        private void makeRoom() throws WorkerException {
            while (slots.size() >= MAX_PENDING) {
                awaitHead();
                drain();
            }
        }

        /** Waits for every file and emits every entry left. Throws the first error in walk order. */
        void finish() throws WorkerException {
            if (thrown != null) {
                return;
            }
            while (!slots.isEmpty()) {
                awaitHead();
                drain();
            }
        }

        private void start() {
            pool = Executors.newFixedThreadPool(THREADS, runnable -> {
                Thread thread = new Thread(runnable, "lockwell-files-" + THREAD_IDS.incrementAndGet());
                thread.setDaemon(true);
                return thread;
            });
            buffers = new ArrayBlockingQueue<>(THREADS);
            for (int i = 0; i < THREADS; i++) {
                buffers.add(ByteBuffer.allocate(BUFFER_BYTES));
            }
        }

        private FileResult run(long position, FileJob job) throws InterruptedException, WorkerException {
            Check check = () -> {
                if (position > failedAt.get()) {
                    throw SKIPPED;
                }
                ctx.checkCancelled();
            };
            ByteBuffer b = buffers.take();
            try {
                check.check();
                FileResult result = job.run(b, bytesRead::addAndGet, check);
                filesDone.incrementAndGet();
                return result;
            } catch (Skipped e) {
                throw e;
            } catch (WorkerException | RuntimeException | Error e) {
                failedAt.accumulateAndGet(position, Math::min);
                throw e;
            } finally {
                if (closed) {
                    Arrays.fill(b.array(), (byte) 0);
                }
                buffers.add(b);
            }
        }

        /** Emits the entries at the head that are ready, in walk order, and throws a failed one. */
        private void drain() throws WorkerException {
            while (!slots.isEmpty()) {
                Slot slot = slots.peek();
                if (slot.result() != null && !slot.result().isDone()) {
                    break;
                }
                slots.poll();
                if (slot.done() != null) {
                    finishFolder(slot.rel(), slot.done());
                } else if (slot.result() == null) {
                    emit(slot.rel(), slot.kind(), slot.size(), slot.mtime(), null, slot.damaged());
                } else {
                    FileResult done = outcome(slot.result());
                    emit(slot.rel(), "file", done.size(), slot.mtime(), done.sha256(), done.damaged());
                }
            }
            progress();
        }

        private void finishFolder(String rel, FolderDone folder) throws WorkerException {
            try {
                setTimes(folder.dst(), folder.times(), folder.probe());
            } catch (WorkerException e) {
                WorkerException error = named(e, rel);
                thrown = error;
                throw error;
            }
        }

        private void emit(String rel, String kind, Long size, FileTime mtime, String sha256, boolean damaged) {
            if (kind.equals("file")) {
                files++;
                bytes += size;
            }
            if (damaged) {
                damagedEntries++;
            }
            emitEntry(rel, kind, size, mtime, sha256, damaged);
        }

        private void progress() {
            ctx.progress(Math.max(files, filesDone.get()), Math.max(bytes, bytesRead.get()));
        }

        private FileResult outcome(Future<FileResult> result) throws WorkerException {
            try {
                return result.get();
            } catch (ExecutionException e) {
                Throwable cause = e.getCause();
                thrown = cause;
                if (cause instanceof WorkerException w) {
                    throw w;
                }
                if (cause instanceof RuntimeException r) {
                    throw r;
                }
                if (cause instanceof Error err) {
                    throw err;
                }
                throw new IllegalStateException("a file job failed", cause);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new WorkerException(ErrorCode.INTERNAL, "interrupted while waiting for a file");
            }
        }

        /**
         * Waits until the entry at the head is done, writing progress meanwhile.
         * {@link ErrorCode#CANCELLED} once the request is cancelled, also while storage doesn't
         * answer the job.
         */
        private void awaitHead() throws WorkerException {
            Slot head = slots.peek();
            if (head == null || head.result() == null) {
                return;
            }
            while (!head.result().isDone()) {
                try {
                    head.result().get(PROGRESS_WAIT_MILLIS, TimeUnit.MILLISECONDS);
                } catch (TimeoutException e) {
                    ctx.checkCancelled();
                    progress();
                } catch (ExecutionException e) {
                    return;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new WorkerException(ErrorCode.INTERNAL, "interrupted while waiting for a file");
                }
            }
        }

        @Override
        public void close() {
            if (pool == null) {
                return;
            }
            // Whatever still runs stops at its next check. On success nothing runs any more.
            failedAt.set(Long.MIN_VALUE);
            closed = true;
            pool.shutdown();
            boolean interrupted = false;
            long cancelledAt = 0;
            while (true) {
                try {
                    if (pool.awaitTermination(PROGRESS_WAIT_MILLIS, TimeUnit.MILLISECONDS)) {
                        break;
                    }
                } catch (InterruptedException e) {
                    interrupted = true;
                }
                // Only a cancelled request leaves a job behind. One that is only slow, such as a
                // flush to a slow disk, is waited for until someone gives up on it. The threads
                // aren't interrupted: that closes the file, which would wait for the stuck call.
                if (ctx.isCancelled()) {
                    long now = System.nanoTime();
                    cancelledAt = cancelledAt == 0 ? now : cancelledAt;
                    if (TimeUnit.NANOSECONDS.toMillis(now - cancelledAt) >= stuckJobWaitMillis) {
                        ctx.leftAStuckJob();
                        break;
                    }
                }
            }
            // A stuck job still holds its buffer, and wipes it itself when it ends.
            List<ByteBuffer> free = new ArrayList<>(THREADS);
            buffers.drainTo(free);
            for (ByteBuffer b : free) {
                Arrays.fill(b.array(), (byte) 0);
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
