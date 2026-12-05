package dev.lockwell.worker;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;
import java.util.Set;
import java.nio.file.OpenOption;
import java.util.Optional;

/** Small filesystem helpers with no-follow and no-replace semantics. */
final class Fs {

    private Fs() {
    }

    /**
     * Parses a controller supplied path. It must be absolute and already normal (no {@code .}
     * or {@code ..} segments), else {@link ErrorCode#PATH_UNSAFE}. Windows device namespace
     * prefixes ({@code \\?\} and {@code \\.\}) are refused: they bypass path normalisation and
     * can name raw devices. Java adds the long path prefix itself where it is needed.
     */
    static Path absolute(String raw, String field) throws WorkerException {
        if (raw.isEmpty() || raw.indexOf('\0') >= 0) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, field + " isn't a valid path");
        }
        String head = raw.length() >= 4 ? raw.substring(0, 4).replace('/', '\\') : raw;
        if (head.equals("\\\\?\\") || head.equals("\\\\.\\")) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, field + " must not use a device namespace prefix");
        }
        Path path;
        try {
            path = Path.of(raw);
        } catch (InvalidPathException e) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, field + " isn't a valid path");
        }
        if (!path.isAbsolute()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, field + " must be an absolute path");
        }
        if (!path.normalize().equals(path)) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, field + " must not contain . or .. segments");
        }
        return path;
    }

    /** Attributes without following links, or empty if nothing exists at {@code path}. */
    static Optional<BasicFileAttributes> attributes(Path path) throws IOException {
        try {
            return Optional.of(Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS));
        } catch (NoSuchFileException e) {
            return Optional.empty();
        }
    }

    /**
     * True for symbolic links, junctions, other reparse points and special files. On Windows a
     * junction is both {@code isDirectory()} and {@code isOther()}, so {@code isOther()} is
     * checked before anything else.
     */
    static boolean isLinkOrSpecial(BasicFileAttributes attrs) {
        return attrs.isOther() || attrs.isSymbolicLink() || (!attrs.isDirectory() && !attrs.isRegularFile());
    }

    /** True for a real directory: not a link, junction or reparse point. */
    static boolean isRealDirectory(BasicFileAttributes attrs) {
        return !attrs.isOther() && !attrs.isSymbolicLink() && attrs.isDirectory();
    }

    /** True for a real regular file: not a link, junction or reparse point. */
    static boolean isRealFile(BasicFileAttributes attrs) {
        return !attrs.isOther() && !attrs.isSymbolicLink() && attrs.isRegularFile();
    }

    /**
     * Reads a small regular file without following links. Returns empty if it doesn't exist.
     * Throws {@link TooLargeException} if it is longer than {@code limit} bytes.
     */
    static Optional<byte[]> readSmallFile(Path file, int limit) throws IOException, TooLargeException, NotRegularFileException {
        Optional<BasicFileAttributes> attrs = attributes(file);
        if (attrs.isEmpty()) {
            return Optional.empty();
        }
        if (!isRealFile(attrs.get())) {
            throw new NotRegularFileException();
        }
        try (SeekableByteChannel ch = Files.newByteChannel(file, Set.<OpenOption>of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
            ByteBuffer buffer = ByteBuffer.allocate(limit + 1);
            while (buffer.hasRemaining()) {
                if (ch.read(buffer) < 0) {
                    break;
                }
            }
            if (buffer.position() > limit) {
                Arrays.fill(buffer.array(), (byte) 0);
                throw new TooLargeException();
            }
            byte[] result = Arrays.copyOf(buffer.array(), buffer.position());
            Arrays.fill(buffer.array(), (byte) 0);
            return Optional.of(result);
        } catch (NoSuchFileException e) {
            return Optional.empty();
        }
    }

    /** Creates {@code file} (never replacing anything), writes {@code data} and forces it to storage. */
    static void writeNewDurable(Path file, byte[] data) throws IOException {
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ByteBuffer buffer = ByteBuffer.wrap(data);
            while (buffer.hasRemaining()) {
                ch.write(buffer);
            }
            ch.force(true);
        }
    }

    /** Name ending of the temporary file {@link #writeNewAtomic} writes before its rename. */
    static final String TEMP_SUFFIX = ".lockwell-tmp";

    /**
     * Creates {@code file} with exactly {@code data} or not at all, never replacing anything:
     * the bytes go to {@code <file>.lockwell-tmp} first, are forced to storage, and the temporary
     * file is then renamed to {@code file} without replacing it. A stop during the write leaves
     * only the temporary file, never a partly written {@code file}. A temporary file left by an
     * earlier stop is removed first: it's never the real file. If {@code file} exists:
     * {@link FileAlreadyExistsException}, and nothing is written.
     */
    static void writeNewAtomic(Path file, byte[] data) throws IOException {
        if (attributes(file).isPresent()) {
            throw new FileAlreadyExistsException(file.toString());
        }
        Path temp = file.resolveSibling(file.getFileName() + TEMP_SUFFIX);
        Files.deleteIfExists(temp);
        writeNewDurable(temp, data);
        try {
            // Without REPLACE_EXISTING the move refuses an existing target: MoveFileEx without
            // the replace flag on Windows, a checked rename on Linux and macOS.
            Files.move(temp, file);
        } catch (IOException e) {
            try {
                Files.deleteIfExists(temp);
            } catch (IOException ignored) {
                // The next write of this file removes it.
            }
            throw e;
        }
    }

    /** Forces an existing regular file to storage, without following a link at {@code file}. */
    static void forceFile(Path file) throws IOException {
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            ch.force(true);
        }
    }

    /**
     * Best effort: forces a directory's entries to storage. Works on Linux and macOS. Windows
     * can't open a directory as a channel, so this is a no-op there.
     */
    static void forceDirectoryBestEffort(Path dir) {
        try (FileChannel ch = FileChannel.open(dir, StandardOpenOption.READ)) {
            ch.force(true);
        } catch (IOException | RuntimeException ignored) {
            // Not supported on this platform or filesystem. The file data itself was forced.
        }
    }

    static final class TooLargeException extends Exception {
        TooLargeException() {
            super("file too large", null, false, false);
        }
    }

    static final class NotRegularFileException extends Exception {
        NotRegularFileException() {
            super("not a regular file", null, false, false);
        }
    }
}
