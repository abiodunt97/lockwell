package dev.lockwell.worker;

import org.cryptomator.cryptolib.api.Masterkey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MasterkeyFilesTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final char[] PASSWORD = "correct horse battery".toCharArray();
    private static MasterkeyFiles keys;
    private static Masterkey key;
    private static String upstreamFile;

    @BeforeAll
    static void createUpstreamFile() throws Exception {
        keys = new MasterkeyFiles(RANDOM);
        key = Masterkey.generate(RANDOM);
        upstreamFile = new String(keys.serialize(key, PASSWORD), StandardCharsets.UTF_8);
    }

    private static Map<String, Object> fields() {
        return TestJson.object(upstreamFile);
    }

    private static byte[] bytes(Map<String, Object> fields) {
        return TestJson.write(fields).getBytes(StandardCharsets.UTF_8);
    }

    private static ErrorCode codeOf(byte[] file) {
        return assertThrows(WorkerException.class, () -> MasterkeyFiles.check(file)).code();
    }

    @Test
    void upstreamDefaultsPass() throws WorkerException {
        MasterkeyFiles.KdfParams params = MasterkeyFiles.check(upstreamFile.getBytes(StandardCharsets.UTF_8));
        assertEquals(999, params.version());
        assertEquals(1 << 15, params.scryptCostParam());
        assertEquals(8, params.scryptBlockSize());
    }

    @Test
    void loadAcceptsRightPasswordAndRejectsWrongOne() throws WorkerException {
        byte[] file = upstreamFile.getBytes(StandardCharsets.UTF_8);
        try (Masterkey loaded = keys.load(file, PASSWORD)) {
            assertTrue(MasterkeyFiles.sameKey(key, loaded));
        }
        assertTrue(keys.accepts(file, PASSWORD));
        assertFalse(keys.accepts(file, "wrong".toCharArray()));
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID,
                assertThrows(WorkerException.class, () -> keys.load(file, "wrong".toCharArray())).code());
    }

    @Test
    void hostileCostIsRejectedBeforeAnyScrypt() {
        Map<String, Object> f = fields();
        f.put("scryptCostParam", 1 << 30);
        byte[] hostile = bytes(f);
        // 2^30 with r=8 would need 1 TiB of memory. The check must fail at once.
        assertTimeoutPreemptively(Duration.ofSeconds(2), () -> {
            assertEquals(ErrorCode.UNSUPPORTED_FORMAT, codeOf(hostile));
            WorkerException e = assertThrows(WorkerException.class, () -> keys.load(hostile, PASSWORD));
            assertEquals(ErrorCode.UNSUPPORTED_FORMAT, e.code());
        });
    }

    @Test
    void kdfBounds() {
        for (int cost : new int[]{1 << 13, (1 << 17) * 2, 3 << 14, 0, -16384}) {
            Map<String, Object> f = fields();
            f.put("scryptCostParam", cost);
            assertEquals(ErrorCode.UNSUPPORTED_FORMAT, codeOf(bytes(f)), "cost " + cost);
        }
        for (int r : new int[]{0, 9, 1024}) {
            Map<String, Object> f = fields();
            f.put("scryptBlockSize", r);
            assertEquals(ErrorCode.UNSUPPORTED_FORMAT, codeOf(bytes(f)), "r " + r);
        }
        for (int cost : new int[]{1 << 14, 1 << 16, 1 << 17}) {
            Map<String, Object> f = fields();
            f.put("scryptCostParam", cost);
            byte[] file = bytes(f);
            assertTrue(assertDoesNotThrowCheck(file), "cost " + cost);
        }
    }

    private static boolean assertDoesNotThrowCheck(byte[] file) {
        try {
            MasterkeyFiles.check(file);
            return true;
        } catch (WorkerException e) {
            return false;
        }
    }

    @Test
    void unknownVersionIsUnsupported() {
        Map<String, Object> f = fields();
        f.put("version", 7);
        assertEquals(ErrorCode.UNSUPPORTED_FORMAT, codeOf(bytes(f)));
    }

    @Test
    void damagedFilesAreAuthFailed() {
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, codeOf("garbage".getBytes(StandardCharsets.UTF_8)));
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, codeOf(new byte[]{(byte) 0xff, (byte) 0xfe}));
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, codeOf((upstreamFile + "{}").getBytes(StandardCharsets.UTF_8)));
        Map<String, Object> missing = fields();
        missing.remove("primaryMasterKey");
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, codeOf(bytes(missing)));
        Map<String, Object> shortKey = fields();
        shortKey.put("hmacMasterKey", "AAAA");
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, codeOf(bytes(shortKey)));
        Map<String, Object> stringCost = fields();
        stringCost.put("scryptCostParam", "16384");
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, codeOf(bytes(stringCost)));
    }

    @Test
    void duplicateKeysCantSmuggleASecondCost() {
        // Gson (inside cryptolib) keeps the last duplicate. The strict pre-check must refuse the file.
        String smuggled = upstreamFile.trim();
        smuggled = smuggled.substring(0, smuggled.length() - 1) + ",\"scryptCostParam\":1073741824}";
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, codeOf(smuggled.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void changePasswordKeepsTheKey() throws WorkerException {
        byte[] file = upstreamFile.getBytes(StandardCharsets.UTF_8);
        char[] newPassword = "a new long passphrase".toCharArray();
        byte[] rewrapped = keys.changePassword(file, PASSWORD, newPassword);
        MasterkeyFiles.KdfParams params = MasterkeyFiles.check(rewrapped);
        assertEquals(1 << 15, params.scryptCostParam());
        try (Masterkey loaded = keys.load(rewrapped, newPassword)) {
            assertTrue(MasterkeyFiles.sameKey(key, loaded));
        }
        assertFalse(keys.accepts(rewrapped, PASSWORD));
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID,
                assertThrows(WorkerException.class, () -> keys.changePassword(file, "wrong".toCharArray(), newPassword)).code());
    }
}
