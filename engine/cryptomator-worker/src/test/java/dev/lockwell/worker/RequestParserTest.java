package dev.lockwell.worker;

import com.fasterxml.jackson.core.util.BufferRecycler;
import com.fasterxml.jackson.core.util.JsonRecyclerPools;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RequestParserTest {

    private final RequestParser parser = new RequestParser();

    private Request parse(String json) throws Exception {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        return parser.parse(bytes, bytes.length);
    }

    private RequestParser.RejectedRequestException rejected(String json) {
        return assertThrows(RequestParser.RejectedRequestException.class, () -> parse(json));
    }

    private void fatal(String json) {
        assertThrows(RequestParser.FatalProtocolException.class, () -> parse(json));
    }

    @Test
    void parsesAuthenticateAndHandsOverThePassword() throws Exception {
        Request r = parse("{\"v\":1,\"id\":7,\"op\":\"authenticate\",\"vaultDir\":\"C:\\\\v\",\"password\":\"p\\u00e4ss word\"}");
        assertEquals(7, r.id);
        assertEquals("authenticate", r.op);
        assertEquals("C:\\v", r.string("vaultDir"));
        char[] password = r.takeSecret("password");
        assertArrayEquals("p\u00e4ss word".toCharArray(), password);
        // Taken secrets are gone from the request.
        assertThrows(WorkerException.class, () -> r.takeSecret("password"));
        assertFalse(r.toString().contains("word"));
    }

    @Test
    void wipeClearsSecretsThatWereNotTaken() throws Exception {
        Request r = parse("{\"v\":1,\"id\":1,\"op\":\"initialize\",\"vaultDir\":\"/v\",\"password\":\"secret\"}");
        r.wipe();
        assertThrows(WorkerException.class, () -> r.takeSecret("password"));
    }

    @Test
    void optionalFieldsDefault() throws Exception {
        Request r = parse("{\"v\":1,\"id\":2,\"op\":\"listTree\",\"handle\":\"00000000000000000000000000000000\"}");
        assertFalse(r.bool("hashes", false));
        Request r2 = parse("{\"op\":\"listTree\",\"id\":3,\"handle\":\"h\",\"hashes\":true,\"v\":1}");
        assertTrue(r2.bool("hashes", false));
    }

    @Test
    void unknownOpIsRejectedWithItsId() {
        RequestParser.RejectedRequestException e = rejected("{\"v\":1,\"id\":42,\"op\":\"format-disk\"}");
        assertEquals(42, e.id);
        assertEquals(ErrorCode.PROTOCOL, e.error.code());
    }

    @Test
    void unknownFieldIsRejected() {
        assertEquals(5, rejected("{\"v\":1,\"id\":5,\"op\":\"hello\",\"extra\":1}").id);
    }

    @Test
    void fieldNotAllowedForOpIsRejected() {
        rejected("{\"v\":1,\"id\":5,\"op\":\"hello\",\"vaultDir\":\"/x\"}");
    }

    @Test
    void missingRequiredFieldIsRejected() {
        rejected("{\"v\":1,\"id\":5,\"op\":\"authenticate\",\"vaultDir\":\"/x\"}");
    }

    @Test
    void wrongTypesAreRejected() {
        rejected("{\"v\":1,\"id\":5,\"op\":\"authenticate\",\"vaultDir\":\"/x\",\"password\":12}");
        rejected("{\"v\":1,\"id\":5,\"op\":\"authenticate\",\"vaultDir\":[\"/x\"],\"password\":\"p\"}");
        rejected("{\"v\":1,\"id\":5,\"op\":\"listTree\",\"handle\":\"h\",\"hashes\":\"yes\"}");
        rejected("{\"v\":1,\"id\":5,\"op\":\"cancel\",\"target\":\"3\"}");
    }

    @Test
    void skipDamagedIsOptionalForTheWalksOutOfAVault() throws Exception {
        for (String op : new String[] {"\"listTree\",\"handle\":\"h\"", "\"exportTree\",\"handle\":\"h\",\"destRoot\":\"/x\""}) {
            String head = "{\"v\":1,\"id\":5,\"op\":" + op;
            assertEquals(false, parse(head + "}").bool("skipDamaged", false));
            assertEquals(true, parse(head + ",\"skipDamaged\":true}").bool("skipDamaged", false));
            assertEquals(false, parse(head + ",\"skipDamaged\":false}").bool("skipDamaged", true));
            rejected(head + ",\"skipDamaged\":\"true\"}");
            rejected(head + ",\"skipDamaged\":null}");
        }
        rejected("{\"v\":1,\"id\":5,\"op\":\"importTree\",\"handle\":\"h\",\"sourceRoot\":\"/x\",\"skipDamaged\":true}");
    }

    @Test
    void wrongVersionIsRejected() {
        rejected("{\"v\":2,\"id\":5,\"op\":\"hello\"}");
        rejected("{\"id\":5,\"op\":\"hello\"}");
    }

    @Test
    void missingOrBadIdIsFatal() {
        fatal("{\"v\":1,\"op\":\"hello\"}");
        fatal("{\"v\":1,\"id\":0,\"op\":\"hello\"}");
        fatal("{\"v\":1,\"id\":-3,\"op\":\"hello\"}");
        fatal("{\"v\":1,\"id\":\"7\",\"op\":\"hello\"}");
        fatal("{\"v\":1,\"id\":1.5,\"op\":\"hello\"}");
        fatal("{\"v\":1,\"id\":123456789012345678901234567890,\"op\":\"hello\"}");
    }

    @Test
    void malformedJsonIsFatal() {
        fatal("");
        fatal("not json");
        fatal("[1,2]");
        fatal("{\"v\":1,\"id\":1,\"op\":\"hello\"");
        fatal("{\"v\":1,\"id\":1,\"op\":\"hello\"} {}");
        fatal("{\"v\":1,\"id\":1,\"op\":\"hello\"}x");
        fatal("{'v':1,'id':1,'op':'hello'}");
    }

    @Test
    void duplicateKeysAreFatal() {
        fatal("{\"v\":1,\"id\":1,\"op\":\"authenticate\",\"vaultDir\":\"/a\",\"vaultDir\":\"/b\",\"password\":\"p\"}");
        fatal("{\"v\":1,\"id\":1,\"id\":2,\"op\":\"hello\"}");
    }

    @Test
    void invalidUtf8IsFatal() {
        byte[] bytes = "{\"v\":1,\"id\":1,\"op\":\"hello\"}".getBytes(StandardCharsets.UTF_8);
        bytes[bytes.length - 3] = (byte) 0xC3;
        assertThrows(RequestParser.FatalProtocolException.class, () -> parser.parse(bytes, bytes.length));
    }

    @Test
    void parseDoesNotModifyTheInputBytes() throws Exception {
        byte[] bytes = "{\"v\":1,\"id\":1,\"op\":\"initialize\",\"vaultDir\":\"/v\",\"password\":\"abc\"}".getBytes(StandardCharsets.UTF_8);
        byte[] copy = bytes.clone();
        Request r = parser.parse(bytes, bytes.length);
        r.wipe();
        assertArrayEquals(copy, bytes);
    }

    /** A long password with escapes, as the Rust client sends one with quotes or backslashes in it. */
    private static String longEscapedPassword() {
        StringBuilder sb = new StringBuilder();
        while (sb.length() < 900) {
            sb.append("Qz\"7\\kP");
        }
        return sb.toString();
    }

    private static String jsonEscape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static boolean contains(char[] haystack, String needle) {
        return new String(haystack).contains(needle);
    }

    @Test
    void longEscapedPasswordIsParsedExactly() throws Exception {
        String password = longEscapedPassword();
        Request r = parse("{\"v\":1,\"id\":1,\"op\":\"initialize\",\"vaultDir\":\"/v\",\"password\":\""
                + jsonEscape(password) + "\"}");
        char[] got = r.takeSecret("password");
        assertArrayEquals(password.toCharArray(), got);
        java.util.Arrays.fill(got, '\0');
    }

    @Test
    void longEscapedPasswordLeavesNoCopyInTheThreadsRecycledBuffers() throws Exception {
        // Jackson's default pool keeps one BufferRecycler per thread. A string with escapes is
        // copied into the parser's text buffer, and a long one spills into extra segments that
        // the parser can't zero. The last segment used to go back into the thread's recycler
        // with password characters in it.
        String password = longEscapedPassword();
        Request r = parse("{\"v\":1,\"id\":1,\"op\":\"initialize\",\"vaultDir\":\"/v\",\"password\":\""
                + jsonEscape(password) + "\"}");
        r.wipe();
        String marker = password.substring(400, 440);
        BufferRecycler recycler = JsonRecyclerPools.threadLocalPool().acquirePooled();
        for (int ix : new int[]{BufferRecycler.CHAR_TOKEN_BUFFER, BufferRecycler.CHAR_CONCAT_BUFFER,
                BufferRecycler.CHAR_TEXT_BUFFER, BufferRecycler.CHAR_NAME_COPY_BUFFER}) {
            char[] buffer = recycler.allocCharBuffer(ix, 0);
            assertFalse(contains(buffer, marker), "recycled char buffer " + ix + " holds password characters");
            recycler.releaseCharBuffer(ix, buffer);
        }
    }

    @Test
    void parserBuffersAreWipedWhenReleased() {
        BufferRecycler recycler = RequestParser.WIPING_POOL.acquirePooled();
        char[] text = recycler.allocCharBuffer(BufferRecycler.CHAR_TEXT_BUFFER, 0);
        assertTrue(text.length >= RequestParser.MIN_TEXT_BUFFER_CHARS, "a valid password never spills out of one segment");
        java.util.Arrays.fill(text, 'x');
        recycler.releaseCharBuffer(BufferRecycler.CHAR_TEXT_BUFFER, text);
        for (char c : text) {
            assertEquals('\0', c);
        }
        byte[] bytes = recycler.allocByteBuffer(BufferRecycler.BYTE_READ_IO_BUFFER, 16);
        java.util.Arrays.fill(bytes, (byte) 7);
        recycler.releaseByteBuffer(BufferRecycler.BYTE_READ_IO_BUFFER, bytes);
        for (byte b : bytes) {
            assertEquals(0, b);
        }
        // Nothing is kept for the next parser.
        assertTrue(recycler.allocCharBuffer(BufferRecycler.CHAR_TEXT_BUFFER, 0) != text);
    }

    @Test
    void everyOpInTheTableParses() throws Exception {
        assertEquals("hello", parse("{\"v\":1,\"id\":1,\"op\":\"hello\"}").op);
        assertEquals("shutdown", parse("{\"v\":1,\"id\":2,\"op\":\"shutdown\"}").op);
        assertEquals("cancel", parse("{\"v\":1,\"id\":3,\"op\":\"cancel\",\"target\":2}").op);
        assertEquals("rewrapAbort", parse("{\"v\":1,\"id\":4,\"op\":\"rewrapAbort\",\"vaultDir\":\"/v\",\"operationId\":\"x\"}").op);
        assertEquals("mount", parse("{\"v\":1,\"id\":5,\"op\":\"mount\",\"handle\":\"h\",\"mountPoint\":\"V:\\\\\",\"readOnly\":false,\"volumeName\":\"Personal\"}").op);
    }

    @Test
    void fileOpsMetadataAndTheMountRootParse() throws Exception {
        Request imported = parse("{\"v\":1,\"id\":1,\"op\":\"importFile\",\"handle\":\"h\",\"sourceFile\":\"C:\\\\a\\\\P.pdf\",\"destPath\":\"content/P.pdf\"}");
        assertEquals("C:\\a\\P.pdf", imported.string("sourceFile"));
        assertEquals("content/P.pdf", imported.string("destPath"));
        Request exported = parse("{\"v\":1,\"id\":2,\"op\":\"exportFile\",\"handle\":\"h\",\"srcPath\":\"content/P.pdf\",\"destFile\":\"/r/P.pdf\"}");
        assertEquals("content/P.pdf", exported.string("srcPath"));
        assertEquals("/r/P.pdf", exported.string("destFile"));
        Request write = parse("{\"v\":1,\"id\":3,\"op\":\"writeMetadata\",\"handle\":\"h\",\"path\":\".lockwell/item.json\",\"json\":\"{\\\"a\\\":1}\"}");
        assertEquals("{\"a\":1}", write.string("json"));
        assertEquals("readMetadata", parse("{\"v\":1,\"id\":4,\"op\":\"readMetadata\",\"handle\":\"h\",\"path\":\".lockwell/item.json\"}").op);
        Request mount = parse("{\"v\":1,\"id\":5,\"op\":\"mount\",\"handle\":\"h\",\"mountPoint\":\"V:\\\\\",\"root\":\"content\"}");
        assertEquals("content", mount.optionalString("root").orElseThrow());
        assertTrue(parse("{\"v\":1,\"id\":6,\"op\":\"mount\",\"handle\":\"h\",\"mountPoint\":\"V:\\\\\"}").optionalString("root").isEmpty());
        // The table is exact: missing, misplaced and mistyped fields are refused.
        rejected("{\"v\":1,\"id\":7,\"op\":\"importFile\",\"handle\":\"h\",\"sourceFile\":\"/a\"}");
        rejected("{\"v\":1,\"id\":8,\"op\":\"importFile\",\"handle\":\"h\",\"sourceFile\":\"/a\",\"destPath\":\"x\",\"root\":\"y\"}");
        rejected("{\"v\":1,\"id\":9,\"op\":\"exportFile\",\"handle\":\"h\",\"srcPath\":\"x\",\"destRoot\":\"/a\"}");
        rejected("{\"v\":1,\"id\":10,\"op\":\"writeMetadata\",\"handle\":\"h\",\"path\":\".lockwell/x\",\"json\":{\"a\":1}}");
        rejected("{\"v\":1,\"id\":11,\"op\":\"readMetadata\",\"handle\":\"h\",\"path\":\".lockwell/x\",\"json\":\"{}\"}");
        rejected("{\"v\":1,\"id\":12,\"op\":\"unmount\",\"handle\":\"h\",\"root\":\"content\"}");
        rejected("{\"v\":1,\"id\":13,\"op\":\"mount\",\"handle\":\"h\",\"mountPoint\":\"V:\\\\\",\"root\":7}");
    }
}
