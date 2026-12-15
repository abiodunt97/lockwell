package dev.lockwell.worker;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.util.BufferRecycler;
import com.fasterxml.jackson.core.util.RecyclerPool;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/**
 * Parses one request line with the Jackson streaming parser.
 *
 * <p>The line is decoded as strict UTF-8 into a {@code char[]} owned by this class, and the
 * parser reads that array directly. Password values are copied out with
 * {@link JsonParser#getTextCharacters()}, and the parser's view of them is zeroed right away
 * (for a value without escapes that view is the decoded line itself, for one with escapes it
 * is the parser's single text segment). Parser buffers come from {@link #WIPING_POOL}, which
 * zeroes them on release and keeps none. The decoded line is zeroed before {@link #parse}
 * returns. The caller zeroes the raw bytes.
 */
final class RequestParser {

    /** The line can't be trusted at all. Respond with id 0 and exit with status 2. */
    static final class FatalProtocolException extends Exception {
        FatalProtocolException(String message) {
            super(message, null, false, false);
        }
    }

    /** The line was well formed with a valid id, but the request is invalid. */
    static final class RejectedRequestException extends Exception {
        final long id;
        final WorkerException error;

        RejectedRequestException(long id, WorkerException error) {
            super(error.getMessage(), null, false, false);
            this.id = id;
            this.error = error;
        }
    }

    enum Kind { STRING, SECRET, BOOL, INT }

    static final Map<String, Kind> FIELDS = Map.ofEntries(
            Map.entry("vaultDir", Kind.STRING),
            Map.entry("password", Kind.SECRET),
            Map.entry("oldPassword", Kind.SECRET),
            Map.entry("newPassword", Kind.SECRET),
            Map.entry("handle", Kind.STRING),
            Map.entry("sourceRoot", Kind.STRING),
            Map.entry("destRoot", Kind.STRING),
            Map.entry("hashes", Kind.BOOL),
            Map.entry("skipDamaged", Kind.BOOL),
            Map.entry("operationId", Kind.STRING),
            Map.entry("mountPoint", Kind.STRING),
            Map.entry("readOnly", Kind.BOOL),
            Map.entry("volumeName", Kind.STRING),
            Map.entry("root", Kind.STRING),
            Map.entry("sourceFile", Kind.STRING),
            Map.entry("destPath", Kind.STRING),
            Map.entry("srcPath", Kind.STRING),
            Map.entry("destFile", Kind.STRING),
            Map.entry("path", Kind.STRING),
            Map.entry("json", Kind.STRING),
            Map.entry("target", Kind.INT));

    record OpSpec(Set<String> required, Set<String> optional) {
        boolean allows(String field) {
            return required.contains(field) || optional.contains(field);
        }
    }

    static final Map<String, OpSpec> OPS = Map.ofEntries(
            Map.entry("hello", spec(Set.of(), Set.of())),
            Map.entry("initialize", spec(Set.of("vaultDir", "password"), Set.of())),
            Map.entry("authenticate", spec(Set.of("vaultDir", "password"), Set.of())),
            Map.entry("importTree", spec(Set.of("handle", "sourceRoot"), Set.of())),
            Map.entry("listTree", spec(Set.of("handle"), Set.of("hashes", "skipDamaged"))),
            Map.entry("exportTree", spec(Set.of("handle", "destRoot"), Set.of("skipDamaged"))),
            Map.entry("importFile", spec(Set.of("handle", "sourceFile", "destPath"), Set.of())),
            Map.entry("exportFile", spec(Set.of("handle", "srcPath", "destFile"), Set.of())),
            Map.entry("writeMetadata", spec(Set.of("handle", "path", "json"), Set.of())),
            Map.entry("readMetadata", spec(Set.of("handle", "path"), Set.of())),
            Map.entry("close", spec(Set.of("handle"), Set.of())),
            Map.entry("rewrapStage", spec(Set.of("vaultDir", "operationId", "oldPassword", "newPassword"), Set.of())),
            Map.entry("rewrapCommit", spec(Set.of("vaultDir", "operationId", "newPassword"), Set.of())),
            Map.entry("rewrapFinish", spec(Set.of("vaultDir", "operationId", "newPassword", "oldPassword"), Set.of())),
            Map.entry("rewrapAbort", spec(Set.of("vaultDir", "operationId"), Set.of())),
            Map.entry("rewrapStatus", spec(Set.of("vaultDir", "operationId"), Set.of())),
            Map.entry("mount", spec(Set.of("handle", "mountPoint"), Set.of("readOnly", "volumeName", "root"))),
            Map.entry("unmount", spec(Set.of("handle"), Set.of())),
            Map.entry("mountActivity", spec(Set.of("handle"), Set.of())),
            Map.entry("setReadOnly", spec(Set.of("handle"), Set.of())),
            Map.entry("auditVault", spec(Set.of("handle"), Set.of())),
            Map.entry("cancel", spec(Set.of("target"), Set.of())),
            Map.entry("shutdown", spec(Set.of(), Set.of())));

    private static OpSpec spec(Set<String> required, Set<String> optional) {
        return new OpSpec(required, optional);
    }

    /**
     * Smallest text buffer a parser gets. A string with escapes is copied into this buffer, and
     * one longer than the buffer spills into extra segments that {@link JsonParser} gives no
     * way to zero. A valid password has at most 1024 UTF-8 bytes, so at most 1024 chars, and
     * always fits in one segment, which {@link #readField} zeroes.
     */
    static final int MIN_TEXT_BUFFER_CHARS = 4096;

    /**
     * Jackson's default pool keeps one {@link BufferRecycler} per thread, so the text buffer of
     * the last parse, password characters included, stayed reachable for the life of the
     * reader thread. This pool gives every parser fresh buffers, keeps none, and zeroes each
     * buffer when the parser releases it.
     */
    static final RecyclerPool<BufferRecycler> WIPING_POOL = new WipingPool();

    private static final class WipingPool implements RecyclerPool<BufferRecycler> {
        private static final long serialVersionUID = 1L;

        @Override
        public BufferRecycler acquirePooled() {
            return new WipingRecycler();
        }

        @Override
        public void releasePooled(BufferRecycler recycler) {
            // Nothing is pooled. The recycler already zeroed its buffers.
        }
    }

    /** Allocates like Jackson, never keeps a buffer, and zeroes every released buffer. */
    private static final class WipingRecycler extends BufferRecycler {

        @Override
        public char[] allocCharBuffer(int ix, int minSize) {
            int size = ix == CHAR_TEXT_BUFFER ? Math.max(minSize, MIN_TEXT_BUFFER_CHARS) : minSize;
            return super.allocCharBuffer(ix, size);
        }

        @Override
        public void releaseCharBuffer(int ix, char[] buffer) {
            if (buffer != null) {
                Arrays.fill(buffer, '\0');
            }
        }

        @Override
        public void releaseByteBuffer(int ix, byte[] buffer) {
            if (buffer != null) {
                Arrays.fill(buffer, (byte) 0);
            }
        }
    }

    private final JsonFactory factory = JsonFactory.builder()
            .recyclerPool(WIPING_POOL)
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder()
                    .maxNestingDepth(8)
                    .maxNumberLength(32)
                    .maxStringLength(Protocol.MAX_LINE_BYTES)
                    .build())
            .build();

    /**
     * Parses {@code bytes[0, length)}. The byte array isn't modified. Every password copy made
     * while parsing is owned by the returned request, or wiped if parsing fails.
     */
    Request parse(byte[] bytes, int length) throws FatalProtocolException, RejectedRequestException {
        char[] text = new char[length];
        int textLength;
        try {
            textLength = decodeUtf8(bytes, length, text);
        } catch (FatalProtocolException e) {
            Arrays.fill(text, '\0');
            throw e;
        }
        Map<String, char[]> secrets = new HashMap<>();
        boolean handedOver = false;
        try {
            Request request = parseChars(text, textLength, secrets);
            handedOver = true;
            return request;
        } finally {
            Arrays.fill(text, '\0');
            if (!handedOver) {
                for (char[] secret : secrets.values()) {
                    Arrays.fill(secret, '\0');
                }
            }
        }
    }

    private static int decodeUtf8(byte[] bytes, int length, char[] out) throws FatalProtocolException {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        ByteBuffer in = ByteBuffer.wrap(bytes, 0, length);
        CharBuffer target = CharBuffer.wrap(out);
        CoderResult result = decoder.decode(in, target, true);
        if (result.isError() || result.isOverflow()) {
            throw new FatalProtocolException("request isn't valid UTF-8");
        }
        result = decoder.flush(target);
        if (result.isError() || result.isOverflow()) {
            throw new FatalProtocolException("request isn't valid UTF-8");
        }
        return target.position();
    }

    private Request parseChars(char[] text, int length, Map<String, char[]> secrets)
            throws FatalProtocolException, RejectedRequestException {
        Long version = null;
        Long id = null;
        String op = null;
        String problem = null;
        Map<String, String> strings = new HashMap<>();
        Map<String, Boolean> booleans = new HashMap<>();
        Map<String, Long> longs = new HashMap<>();
        Set<String> present = new java.util.HashSet<>();
        try (JsonParser p = factory.createParser(text, 0, length)) {
            if (p.nextToken() != JsonToken.START_OBJECT) {
                throw new FatalProtocolException("request isn't a JSON object");
            }
            while (true) {
                JsonToken token = p.nextToken();
                if (token == JsonToken.END_OBJECT) {
                    break;
                }
                if (token != JsonToken.FIELD_NAME) {
                    throw new FatalProtocolException("malformed request");
                }
                String name = p.currentName();
                JsonToken value = p.nextToken();
                if (value == null) {
                    throw new FatalProtocolException("malformed request");
                }
                switch (name) {
                    case "v" -> version = integerOrNull(p, value);
                    case "id" -> id = integerOrNull(p, value);
                    case "op" -> {
                        if (value == JsonToken.VALUE_STRING) {
                            op = p.getText();
                        } else {
                            problem = firstProblem(problem, "op must be a string");
                            p.skipChildren();
                        }
                    }
                    default -> {
                        Kind kind = FIELDS.get(name);
                        if (kind == null) {
                            problem = firstProblem(problem, "unknown field");
                            p.skipChildren();
                            continue;
                        }
                        present.add(name);
                        problem = firstProblem(problem, readField(p, value, name, kind, strings, booleans, longs, secrets));
                    }
                }
            }
            if (p.nextToken() != null) {
                throw new FatalProtocolException("trailing data after request");
            }
        } catch (IOException e) {
            // JsonParseException, StreamConstraintsException and friends. Never echo the input.
            throw new FatalProtocolException("malformed request");
        }

        if (id == null || id <= 0) {
            throw new FatalProtocolException("request id missing or invalid");
        }
        if (version == null || version != Protocol.VERSION) {
            throw rejected(id, "unsupported protocol version");
        }
        if (op == null && problem == null) {
            throw rejected(id, "missing op");
        }
        if (problem != null) {
            throw rejected(id, problem);
        }
        OpSpec spec = OPS.get(op);
        if (spec == null) {
            throw rejected(id, "unknown op");
        }
        for (String field : present) {
            if (!spec.allows(field)) {
                throw rejected(id, "field " + field + " isn't allowed for " + op);
            }
        }
        for (String field : spec.required()) {
            if (!present.contains(field)) {
                throw rejected(id, "missing field " + field);
            }
        }
        return new Request(id, op, strings, booleans, longs, secrets);
    }

    private static String readField(JsonParser p, JsonToken value, String name, Kind kind,
                                    Map<String, String> strings, Map<String, Boolean> booleans,
                                    Map<String, Long> longs, Map<String, char[]> secrets) throws IOException {
        switch (kind) {
            case STRING -> {
                if (value != JsonToken.VALUE_STRING) {
                    p.skipChildren();
                    return "field " + name + " must be a string";
                }
                strings.put(name, p.getText());
                return null;
            }
            case SECRET -> {
                if (value != JsonToken.VALUE_STRING) {
                    p.skipChildren();
                    return "field " + name + " must be a string";
                }
                char[] buffer = p.getTextCharacters();
                int offset = p.getTextOffset();
                int count = p.getTextLength();
                char[] copy = Arrays.copyOfRange(buffer, offset, offset + count);
                // Best effort: zero the parser's view of the value. The current token is never
                // read again, and the next token resets the parser's text buffer.
                Arrays.fill(buffer, offset, offset + count, '\0');
                char[] previous = secrets.put(name, copy);
                if (previous != null) {
                    Arrays.fill(previous, '\0');
                }
                return null;
            }
            case BOOL -> {
                if (value != JsonToken.VALUE_TRUE && value != JsonToken.VALUE_FALSE) {
                    p.skipChildren();
                    return "field " + name + " must be a boolean";
                }
                booleans.put(name, value == JsonToken.VALUE_TRUE);
                return null;
            }
            case INT -> {
                Long number = integerOrNull(p, value);
                if (number == null) {
                    return "field " + name + " must be an integer";
                }
                longs.put(name, number);
                return null;
            }
            default -> throw new IllegalStateException("unhandled field kind");
        }
    }

    private static Long integerOrNull(JsonParser p, JsonToken value) throws IOException {
        if (value != JsonToken.VALUE_NUMBER_INT) {
            p.skipChildren();
            return null;
        }
        JsonParser.NumberType type = p.getNumberType();
        if (type != JsonParser.NumberType.INT && type != JsonParser.NumberType.LONG) {
            return null;
        }
        return p.getLongValue();
    }

    private static String firstProblem(String existing, String candidate) {
        return existing != null ? existing : candidate;
    }

    private static RejectedRequestException rejected(long id, String message) {
        return new RejectedRequestException(id, WorkerException.protocol(message));
    }
}
