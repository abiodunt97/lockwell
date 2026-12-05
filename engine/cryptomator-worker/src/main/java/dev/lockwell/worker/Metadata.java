package dev.lockwell.worker;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * {@code writeMetadata} and {@code readMetadata} (protocol section 4.16): small JSON files of
 * Lockwell's own inside the vault, only under {@code .lockwell/}. They're vault files like any
 * other, so cryptofs encrypts their names and contents.
 *
 * <p>Every document is checked with the same strict rule on the way in and on the way out (see
 * {@link #problem}). A write is atomic inside the vault: the bytes go to a new temporary file next
 * to the target, which is forced to storage and then moved over the target with
 * {@link StandardCopyOption#ATOMIC_MOVE}. The result is read back and compared. Neither the path
 * nor the content ever reaches a message or a log line: the metadata of a protected file holds
 * its original name.
 */
final class Metadata {

    /** Largest document, in UTF-8 bytes. */
    static final int MAX_BYTES = 64 * 1024;
    /** Deepest nesting of objects and arrays. The top-level object is depth 1. */
    static final int MAX_DEPTH = 32;
    /** Prefix of the temporary file a write creates next to its target. */
    static final String TEMP_PREFIX = ".lockwell-tmp-";

    private static final HexFormat HEX = HexFormat.of();
    private static final JsonFactory JSON = JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder()
                    .maxNestingDepth(MAX_DEPTH)
                    .maxNumberLength(MAX_BYTES)
                    .maxStringLength(MAX_BYTES)
                    .build())
            .build();

    private Metadata() {
    }

    /**
     * Null if {@code json} is one JSON object within the limits, else a short reason that never
     * repeats the content. The rule: at most {@link #MAX_BYTES} UTF-8 bytes, valid Unicode (no
     * unpaired surrogate, also not from a {@code \\u} escape), strict JSON (no comments, no
     * {@code NaN}, no trailing commas), a single top-level object and nothing after it apart from
     * white space, no duplicate key in any object, at most {@link #MAX_DEPTH} levels of nesting,
     * and every number finite when read as a double. The Rust client applies the same rule.
     */
    static String problem(String json) {
        byte[] utf8;
        try {
            utf8 = encodeStrict(json);
        } catch (CharacterCodingException e) {
            return "json isn't valid Unicode";
        }
        int length = utf8.length;
        Arrays.fill(utf8, (byte) 0);
        if (length > MAX_BYTES) {
            return "json is larger than 64 KiB";
        }
        try (JsonParser p = JSON.createParser(json)) {
            if (p.nextToken() != JsonToken.START_OBJECT) {
                return "json must be a JSON object";
            }
            int depth = 1;
            while (depth > 0) {
                JsonToken t = p.nextToken();
                if (t == null) {
                    return "json is incomplete";
                }
                switch (t) {
                    case START_OBJECT, START_ARRAY -> depth++;
                    case END_OBJECT, END_ARRAY -> depth--;
                    case FIELD_NAME, VALUE_STRING -> {
                        if (hasUnpairedSurrogate(p.getText())) {
                            return "json isn't valid Unicode";
                        }
                    }
                    case VALUE_NUMBER_FLOAT -> {
                        if (!Double.isFinite(p.getDoubleValue())) {
                            return "json has a number out of range";
                        }
                    }
                    case VALUE_NUMBER_INT -> {
                        if (p.getNumberType() == JsonParser.NumberType.BIG_INTEGER
                                && !Double.isFinite(p.getBigIntegerValue().doubleValue())) {
                            return "json has a number out of range";
                        }
                    }
                    default -> {
                        // true, false and null.
                    }
                }
            }
            if (p.nextToken() != null) {
                return "json has data after the object";
            }
            return null;
        } catch (IOException e) {
            // JsonParseException, StreamConstraintsException (depth, duplicates) and friends.
            // Never echo the input.
            return "json isn't a valid JSON object";
        }
    }

    static Map<String, Object> write(Session s, String rawPath, String json, SecureRandom random) throws WorkerException {
        if (s.isMounted()) {
            throw new WorkerException(ErrorCode.ITEM_BUSY, "handle is mounted");
        }
        List<String> names = VaultPaths.metadata(rawPath);
        String problem = problem(json);
        if (problem != null) {
            throw WorkerException.protocol(problem);
        }
        byte[] data = json.getBytes(StandardCharsets.UTF_8);
        try {
            int firstMissing = VaultPaths.existingFolders(s.fs, names, s.vaultDir);
            Path target = VaultPaths.resolve(s.fs, names);
            if (firstMissing < names.size() - 1) {
                VaultPaths.createFolders(s.fs, names, firstMissing, s.vaultDir);
            } else {
                Optional<BasicFileAttributes> existing = attributes(target, s.vaultDir);
                if (existing.isPresent()) {
                    requireRegularFile(existing.get());
                }
            }
            byte[] suffix = new byte[16];
            random.nextBytes(suffix);
            Path temp = target.resolveSibling(TEMP_PREFIX + HEX.formatHex(suffix));
            try {
                Fs.writeNewDurable(temp, data);
            } catch (FileAlreadyExistsException e) {
                throw new WorkerException(ErrorCode.DESTINATION_EXISTS, "a temporary metadata file already exists");
            } catch (IOException e) {
                deleteQuietly(temp);
                throw Errors.io(e, Errors.Step.WRITE, s.vaultDir, "writing a metadata file");
            }
            try {
                // ATOMIC_MOVE makes Files.move ignore every other option. cryptofs passes both to
                // the storage's own move, which replaces the target in one step (MoveFileEx with
                // replace on Windows, rename(2) elsewhere). REPLACE_EXISTING also tells cryptofs
                // not to refuse an existing target first.
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                deleteQuietly(temp);
                throw new WorkerException(ErrorCode.UNSUPPORTED_FS, "storage doesn't support atomic replace");
            } catch (IOException e) {
                deleteQuietly(temp);
                throw Errors.io(e, Errors.Step.REPLACE, s.vaultDir, "replacing a metadata file");
            }
            byte[] readBack = readBytes(target, s.vaultDir)
                    .orElseThrow(() -> new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, "the metadata file vanished after it was written"));
            boolean same = Arrays.equals(readBack, data);
            Arrays.fill(readBack, (byte) 0);
            if (!same) {
                throw new WorkerException(ErrorCode.VERIFICATION_FAILED, "the metadata file read back doesn't match");
            }
            return Map.of();
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }

    static Map<String, Object> read(Session s, String rawPath) throws WorkerException {
        List<String> names = VaultPaths.metadata(rawPath);
        Optional<BasicFileAttributes> found = VaultPaths.item(s.fs, names, s.vaultDir);
        Map<String, Object> result = new LinkedHashMap<>();
        if (found.isEmpty()) {
            result.put("json", null);
            return result;
        }
        requireRegularFile(found.get());
        Path target = VaultPaths.resolve(s.fs, names);
        Optional<byte[]> bytes = readBytes(target, s.vaultDir);
        if (bytes.isEmpty()) {
            result.put("json", null);
            return result;
        }
        String text;
        try {
            text = decodeStrict(bytes.get());
        } catch (CharacterCodingException e) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "the metadata file isn't UTF-8");
        } finally {
            Arrays.fill(bytes.get(), (byte) 0);
        }
        if (problem(text) != null) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "the metadata file isn't a valid JSON object");
        }
        result.put("json", text);
        return result;
    }

    private static void requireRegularFile(BasicFileAttributes attrs) throws WorkerException {
        if (attrs.isOther() || attrs.isSymbolicLink()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "the metadata path is a link");
        }
        if (attrs.isDirectory()) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, "the metadata path is a folder");
        }
        if (!attrs.isRegularFile()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "the metadata path isn't a regular file");
        }
    }

    private static Optional<BasicFileAttributes> attributes(Path path, Path probe) throws WorkerException {
        try {
            return Fs.attributes(path);
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, probe, "checking a metadata file");
        }
    }

    /** At most {@link #MAX_BYTES} bytes, without following links. Empty if the file is gone. */
    private static Optional<byte[]> readBytes(Path file, Path probe) throws WorkerException {
        try {
            return Fs.readSmallFile(file, MAX_BYTES);
        } catch (Fs.TooLargeException e) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "the metadata file is larger than 64 KiB");
        } catch (Fs.NotRegularFileException e) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "the metadata path isn't a regular file");
        } catch (UnsupportedOperationException e) {
            // cryptofs refuses NOFOLLOW_LINKS on a symbolic link this way.
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "the metadata path is a link");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, probe, "reading a metadata file");
        }
    }

    private static void deleteQuietly(Path temp) {
        try {
            Files.deleteIfExists(temp);
        } catch (IOException | RuntimeException ignored) {
            // A leftover temporary file holds only the new document, encrypted like the rest.
        }
    }

    private static byte[] encodeStrict(String text) throws CharacterCodingException {
        ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(text));
        byte[] out = new byte[encoded.remaining()];
        encoded.get(out);
        if (encoded.hasArray()) {
            Arrays.fill(encoded.array(), (byte) 0);
        }
        return out;
    }

    private static String decodeStrict(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
    }

    private static boolean hasUnpairedSurrogate(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= text.length() || !Character.isLowSurrogate(text.charAt(i + 1))) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }
}
