package dev.lockwell.worker;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.text.Normalizer;
import java.util.List;
import java.util.Optional;

/**
 * Paths inside a vault that a request names: {@code destPath}, {@code srcPath}, {@code path} and
 * the mount {@code root} (protocol section 3). They follow the grammar of reported paths:
 * relative, {@code /} separated, no leading or trailing {@code /}, Unicode NFC, and no name that
 * is empty, {@code .} or {@code ..} or has a character below U+0020. A path that creates an item
 * ({@code destPath}, metadata {@code path}) must also pass the portable name rule of
 * {@link Names#problem}. Every refusal is {@link ErrorCode#PATH_UNSAFE}, and no message ever
 * repeats the path.
 */
final class VaultPaths {

    /** The folder that holds Lockwell's encrypted app metadata inside a vault. */
    static final String METADATA_DIR = ".lockwell";

    private VaultPaths() {
    }

    /**
     * Checks {@code raw} and returns its names. With {@code portable}, every name must also pass
     * the portable name rule.
     */
    static List<String> parse(String raw, String field, boolean portable) throws WorkerException {
        if (raw.isEmpty()) {
            throw unsafe(field + " is empty");
        }
        if (!Normalizer.isNormalized(raw, Normalizer.Form.NFC)) {
            throw unsafe(field + " isn't in Unicode NFC");
        }
        List<String> names = List.of(raw.split("/", -1));
        for (String name : names) {
            String problem = portable ? Names.problem(name) : grammarProblem(name);
            if (problem != null) {
                throw unsafe(field + ": " + problem);
            }
        }
        return names;
    }

    /**
     * A metadata path: {@code .lockwell/} and at least one more name, every name portable.
     */
    static List<String> metadata(String raw) throws WorkerException {
        List<String> names = parse(raw, "path", true);
        if (names.size() < 2 || !names.getFirst().equals(METADATA_DIR)) {
            throw unsafe("path must be inside the " + METADATA_DIR + " folder");
        }
        return names;
    }

    /** The absolute path of {@code names} in {@code fs}. */
    static Path resolve(FileSystem fs, List<String> names) throws WorkerException {
        Path path = fs.getPath("/");
        for (String name : names) {
            path = resolveOne(path, name);
        }
        return path;
    }

    /**
     * Checks the folders that lead to the last of {@code names}, from the top. Returns the index
     * of the first one that doesn't exist, or {@code names.size() - 1} if all of them exist. A
     * link, junction or reparse point on the way is {@link ErrorCode#PATH_UNSAFE}. Something that
     * isn't a folder is {@link ErrorCode#INVALID_SELECTION}.
     */
    static int existingFolders(FileSystem fs, List<String> names, Path probe) throws WorkerException {
        Path path = fs.getPath("/");
        for (int i = 0; i < names.size() - 1; i++) {
            path = resolveOne(path, names.get(i));
            Optional<BasicFileAttributes> attrs = attributes(path, probe);
            if (attrs.isEmpty()) {
                return i;
            }
            requireFolder(attrs.get(), "a folder on the vault path");
        }
        return names.size() - 1;
    }

    /**
     * The attributes of the item at the end of {@code names}, or empty if it or a folder above it
     * doesn't exist. Folders on the way are checked as in {@link #existingFolders}.
     */
    static Optional<BasicFileAttributes> item(FileSystem fs, List<String> names, Path probe) throws WorkerException {
        if (existingFolders(fs, names, probe) < names.size() - 1) {
            return Optional.empty();
        }
        return attributes(resolve(fs, names), probe);
    }

    /**
     * The existing folder at {@code names}. Missing: {@link ErrorCode#PAYLOAD_MISSING}. A link
     * anywhere on the way: {@link ErrorCode#PATH_UNSAFE}. Not a folder:
     * {@link ErrorCode#INVALID_SELECTION}.
     */
    static Path requireFolder(FileSystem fs, List<String> names, String what, Path probe) throws WorkerException {
        Optional<BasicFileAttributes> attrs = item(fs, names, probe);
        if (attrs.isEmpty()) {
            throw new WorkerException(ErrorCode.PAYLOAD_MISSING, what + " is missing from the vault");
        }
        requireFolder(attrs.get(), what);
        return resolve(fs, names);
    }

    /** Creates the missing folders {@code names[from .. names.size() - 2]}. */
    static void createFolders(FileSystem fs, List<String> names, int from, Path probe) throws WorkerException {
        Path path = resolve(fs, names.subList(0, from));
        for (int i = from; i < names.size() - 1; i++) {
            path = resolveOne(path, names.get(i));
            try {
                Files.createDirectory(path);
            } catch (FileAlreadyExistsException e) {
                throw new WorkerException(ErrorCode.DESTINATION_EXISTS, "a folder on the vault path appeared during the operation");
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.WRITE, probe, "creating a folder in the vault");
            }
        }
    }

    private static void requireFolder(BasicFileAttributes attrs, String what) throws WorkerException {
        if (attrs.isOther() || attrs.isSymbolicLink()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, what + " is a link, junction or reparse point");
        }
        if (!attrs.isDirectory()) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, what + " isn't a folder");
        }
    }

    private static Path resolveOne(Path dir, String name) throws WorkerException {
        try {
            Path child = dir.resolve(name);
            if (!dir.equals(child.getParent())) {
                throw unsafe("a name can't be used as a path component");
            }
            return child;
        } catch (InvalidPathException e) {
            throw unsafe("a name isn't valid in the vault");
        }
    }

    private static Optional<BasicFileAttributes> attributes(Path path, Path probe) throws WorkerException {
        try {
            return Fs.attributes(path);
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, probe, "reading attributes in the vault");
        }
    }

    /**
     * The grammar rule for one name of a vault path: not empty, {@code .} or {@code ..}, no
     * {@code /}, no character below U+0020, and no unpaired surrogate (a request can carry one in
     * a JSON escape, and it can't be stored).
     */
    private static String grammarProblem(String name) {
        String problem = Names.reportProblem(name);
        if (problem != null) {
            return problem;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= name.length() || !Character.isLowSurrogate(name.charAt(i + 1))) {
                    return "a name isn't valid Unicode";
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return "a name isn't valid Unicode";
            }
        }
        return null;
    }

    private static WorkerException unsafe(String message) {
        return new WorkerException(ErrorCode.PATH_UNSAFE, message);
    }
}
