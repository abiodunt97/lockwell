package dev.lockwell.worker;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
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
import java.util.Deque;
import java.nio.file.OpenOption;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Tree walks for {@code importTree}, {@code exportTree} and {@code listTree} (protocol sections
 * 4.4 to 4.6).
 *
 * <p>Walks never follow links: entries are listed with a directory stream, attributes are read
 * with {@link LinkOption#NOFOLLOW_LINKS}, and anything that is a symbolic link, junction,
 * reparse point or special file stops the walk with {@link ErrorCode#PATH_UNSAFE}. Files are
 * created with {@link StandardOpenOption#CREATE_NEW} only, so nothing is ever overwritten.
 * Copies use one bounded 1 MiB buffer. The walk is iterative, so deep trees can't overflow the
 * stack.
 */
final class TreeOps {

    static final int BUFFER_BYTES = 1024 * 1024;
    static final long CANCEL_CHECK_BYTES = 64L * 1024 * 1024;
    private static final HexFormat HEX = HexFormat.of();

    private final OpContext ctx;
    private final ByteBuffer buffer = ByteBuffer.allocate(BUFFER_BYTES);
    private long files;
    private long dirs;
    private long bytes;
    /** A single file copy: an existing destination is DESTINATION_EXISTS, never a name collision. */
    private boolean singleFile;

    TreeOps(OpContext ctx) {
        this.ctx = ctx;
    }

    /** Which way a copy goes. Decides how errors are classified. */
    enum Direction { IMPORT, EXPORT }

    private record Frame(Path src, Path dst, String rel, FileTime mtime, Iterator<Child> children) {
    }

    private record Child(String sourceName, String nfcName) {
    }

    /**
     * Copies the tree under {@code srcRoot} into the existing empty directory {@code dstRoot}.
     * {@code srcProbe} and {@code dstProbe} are paths used to tell lost storage from other errors.
     */
    Map<String, Object> copyTree(Path srcRoot, Path dstRoot, Direction direction, Path srcProbe, Path dstProbe)
            throws WorkerException {
        Errors.Step readStep = direction == Direction.IMPORT ? Errors.Step.READ_SOURCE : Errors.Step.READ_VAULT;
        try {
            Deque<Frame> stack = new ArrayDeque<>();
            stack.push(new Frame(srcRoot, dstRoot, "", null, listChildren(srcRoot, readStep, srcProbe, "")));
            while (!stack.isEmpty()) {
                Frame frame = stack.peek();
                if (!frame.children().hasNext()) {
                    stack.pop();
                    if (frame.mtime() != null) {
                        try {
                            setMtime(frame.dst(), frame.mtime(), dstProbe);
                        } catch (WorkerException e) {
                            throw named(e, frame.rel());
                        }
                    }
                    continue;
                }
                ctx.checkCancelled();
                Child child = frame.children().next();
                String rel = frame.rel().isEmpty() ? child.nfcName() : frame.rel() + "/" + child.nfcName();
                try {
                    Path src = resolve(frame.src(), child.sourceName());
                    Path dst = resolve(frame.dst(), child.nfcName());
                    BasicFileAttributes attrs = readAttributes(src, readStep, srcProbe);
                    if (Fs.isLinkOrSpecial(attrs)) {
                        throw linkRefused();
                    }
                    if (attrs.isDirectory()) {
                        createDirectory(dst, direction, dstProbe);
                        dirs++;
                        FileTime mtime = attrs.lastModifiedTime();
                        emitEntry(rel, "dir", null, mtime, null);
                        stack.push(new Frame(src, dst, rel, mtime, listChildren(src, readStep, srcProbe, rel)));
                    } else {
                        FileTime mtime = attrs.lastModifiedTime();
                        MessageDigest md = MasterkeyFiles.sha256();
                        long size = copyFile(src, dst, md, direction, readStep, srcProbe, dstProbe);
                        setMtime(dst, mtime, dstProbe);
                        files++;
                        bytes += size;
                        emitEntry(rel, "file", size, mtime, HEX.formatHex(md.digest()));
                        ctx.progress(files, bytes);
                    }
                } catch (WorkerException e) {
                    throw named(e, rel);
                }
            }
            return totals();
        } finally {
            wipeBuffer();
        }
    }

    /**
     * Copies one regular file for {@code importFile} or {@code exportFile} (protocol sections
     * 4.14 and 4.15) and reports it as one entry with the vault path {@code rel}. {@code dst}
     * must not exist: it's created with {@link StandardOpenOption#CREATE_NEW}, and an existing
     * item there is {@link ErrorCode#DESTINATION_EXISTS}. The source is opened without following
     * links. {@code mtime} is applied to the copy.
     */
    Map<String, Object> copyOneFile(Path src, Path dst, String rel, FileTime mtime, Direction direction,
                                    Path srcProbe, Path dstProbe) throws WorkerException {
        Errors.Step readStep = direction == Direction.IMPORT ? Errors.Step.READ_SOURCE : Errors.Step.READ_VAULT;
        singleFile = true;
        try {
            ctx.checkCancelled();
            MessageDigest md = MasterkeyFiles.sha256();
            long size = copyFile(src, dst, md, direction, readStep, srcProbe, dstProbe);
            setMtime(dst, mtime, dstProbe);
            files++;
            bytes += size;
            emitEntry(rel, "file", size, mtime, HEX.formatHex(md.digest()));
            ctx.progress(files, bytes);
            return totals();
        } finally {
            wipeBuffer();
        }
    }

    /** Walks a vault's cleartext view and reports every entry (protocol section 4.5). */
    Map<String, Object> listTree(Path vaultRoot, boolean hashes, Path probe) throws WorkerException {
        try {
            Deque<Frame> stack = new ArrayDeque<>();
            stack.push(new Frame(vaultRoot, null, "", null, listNames(vaultRoot, probe)));
            while (!stack.isEmpty()) {
                Frame frame = stack.peek();
                if (!frame.children().hasNext()) {
                    stack.pop();
                    continue;
                }
                ctx.checkCancelled();
                Child child = frame.children().next();
                Path path = resolve(frame.src(), child.sourceName());
                String rel = frame.rel().isEmpty() ? child.nfcName() : frame.rel() + "/" + child.nfcName();
                BasicFileAttributes attrs = readAttributes(path, Errors.Step.READ_VAULT, probe);
                if (attrs.isSymbolicLink()) {
                    emitEntry(rel, "symlink", null, attrs.lastModifiedTime(), null);
                } else if (attrs.isDirectory()) {
                    dirs++;
                    emitEntry(rel, "dir", null, attrs.lastModifiedTime(), null);
                    stack.push(new Frame(path, null, rel, null, listNames(path, probe)));
                } else if (attrs.isRegularFile()) {
                    long size;
                    String hash = null;
                    if (hashes) {
                        MessageDigest md = MasterkeyFiles.sha256();
                        size = hashFile(path, md, probe);
                        hash = HEX.formatHex(md.digest());
                    } else {
                        size = attrs.size();
                    }
                    files++;
                    bytes += size;
                    emitEntry(rel, "file", size, attrs.lastModifiedTime(), hash);
                    ctx.progress(files, bytes);
                } else {
                    throw linkRefused();
                }
            }
            return totals();
        } finally {
            wipeBuffer();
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
    private Iterator<Child> listNames(Path dir, Path probe) throws WorkerException {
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
        return children.iterator();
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

    private static BasicFileAttributes readAttributes(Path path, Errors.Step step, Path probe) throws WorkerException {
        try {
            return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            throw Errors.io(e, step, probe, "reading attributes");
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

    private long copyFile(Path src, Path dst, MessageDigest md, Direction direction, Errors.Step readStep,
                          Path srcProbe, Path dstProbe) throws WorkerException {
        long total = 0;
        long sinceCheck = 0;
        try (SeekableByteChannel in = openForRead(src, readStep, srcProbe);
             FileChannel out = openNew(dst, direction, dstProbe)) {
            while (true) {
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
                } catch (IOException e) {
                    throw Errors.io(e, Errors.Step.WRITE, dstProbe, "writing a file");
                }
                total += n;
                sinceCheck += n;
                if (sinceCheck >= CANCEL_CHECK_BYTES) {
                    sinceCheck = 0;
                    ctx.checkCancelled();
                }
                ctx.progress(files, bytes + total);
            }
            try {
                out.force(true);
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.WRITE, dstProbe, "flushing a file");
            }
        } catch (IOException e) {
            // Thrown by close(). For the vault side this is where buffered ciphertext is written.
            throw Errors.io(e, Errors.Step.WRITE, dstProbe, "closing a file");
        }
        return total;
    }

    private long hashFile(Path path, MessageDigest md, Path probe) throws WorkerException {
        long total = 0;
        long sinceCheck = 0;
        try (SeekableByteChannel in = openForRead(path, Errors.Step.READ_VAULT, probe)) {
            while (true) {
                buffer.clear();
                int n = in.read(buffer);
                if (n < 0) {
                    break;
                }
                md.update(buffer.array(), 0, n);
                total += n;
                sinceCheck += n;
                if (sinceCheck >= CANCEL_CHECK_BYTES) {
                    sinceCheck = 0;
                    ctx.checkCancelled();
                }
                ctx.progress(files, bytes + total);
            }
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, probe, "reading a file");
        }
        return total;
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

    private FileChannel openNew(Path path, Direction direction, Path probe) throws WorkerException {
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
     * Sets the last-modified time of {@code path} itself. {@code Files.setLastModifiedTime}
     * follows links, so a link swapped in after the item was created would redirect the change
     * to its target. The attribute view with {@link LinkOption#NOFOLLOW_LINKS} never does.
     */
    static void setMtime(Path path, FileTime mtime, Path probe) throws WorkerException {
        try {
            BasicFileAttributeView view = Files.getFileAttributeView(path, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (view == null) {
                throw new WorkerException(ErrorCode.UNSUPPORTED_FS, "setting a modification time isn't supported");
            }
            view.setTimes(mtime, null, null);
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, probe, "setting a modification time");
        }
    }

    private void emitEntry(String rel, String kind, Long size, FileTime mtime, String sha256) {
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
        });
    }

    private static WorkerException linkRefused() {
        return new WorkerException(ErrorCode.PATH_UNSAFE, "links, junctions, reparse points and special files aren't supported");
    }

    private void wipeBuffer() {
        Arrays.fill(buffer.array(), (byte) 0);
    }
}
