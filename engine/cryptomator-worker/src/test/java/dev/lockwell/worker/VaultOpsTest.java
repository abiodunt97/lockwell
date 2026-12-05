package dev.lockwell.worker;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import org.cryptomator.cryptolib.api.Masterkey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VaultOpsTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private final MasterkeyFiles keys = new MasterkeyFiles(RANDOM);
    private final VaultOps vaults = new VaultOps(keys);

    @TempDir
    Path tmp;
    private Path vault;

    private static char[] pw(String s) {
        return s.toCharArray();
    }

    @BeforeEach
    void createVault() throws WorkerException {
        vault = tmp.resolve("vault");
        vaults.initialize(vault, pw("old password here"));
    }

    private ErrorCode authCode(String password) {
        return assertThrows(WorkerException.class, () -> vaults.authenticate(vault, pw(password))).code();
    }

    private byte[] rawKey() throws Exception {
        try (Masterkey key = keys.load(Files.readAllBytes(vault.resolve("masterkey.cryptomator")), pw("old password here"))) {
            return key.getEncoded().clone();
        }
    }

    @Test
    void pathChecks() throws WorkerException {
        assertEquals(ErrorCode.PATH_UNSAFE, assertThrows(WorkerException.class, () -> Fs.absolute("relative", "p")).code());
        assertEquals(ErrorCode.PATH_UNSAFE, assertThrows(WorkerException.class, () -> Fs.absolute("", "p")).code());
        assertEquals(ErrorCode.PATH_UNSAFE, assertThrows(WorkerException.class,
                () -> Fs.absolute(tmp.toString() + java.io.File.separator + ".." + java.io.File.separator + "x", "p")).code());
        assertEquals(ErrorCode.PATH_UNSAFE, assertThrows(WorkerException.class, () -> Fs.absolute("\\\\?\\C:\\x", "p")).code());
        assertEquals(ErrorCode.PATH_UNSAFE, assertThrows(WorkerException.class, () -> Fs.absolute("\\\\.\\PhysicalDrive0", "p")).code());
        assertEquals(ErrorCode.PATH_UNSAFE, assertThrows(WorkerException.class, () -> Fs.absolute("a\0b", "p")).code());
        assertEquals(tmp, Fs.absolute(tmp.toString(), "p"));
    }

    @Test
    void canonicalVaultId() throws WorkerException {
        assertEquals("8c3e7ab9-5f94-4b76-a0a5-786cba9888bd", VaultOps.canonicalVaultId("8C3E7AB9-5F94-4B76-A0A5-786CBA9888BD"));
        for (String bad : new String[]{null, "", "not-a-uuid", "8c3e7ab95f944b76a0a5786cba9888bd", "{8c3e7ab9-5f94-4b76-a0a5-786cba9888bd}",
                "8c3e7ab9-5f94-4b76-a0a5-786cba9888bz"}) {
            assertThrows(WorkerException.class, () -> VaultOps.canonicalVaultId(bad));
        }
    }

    @Test
    void foreignKeyIdIsUnsupported() throws Exception {
        String token = JWT.create().withKeyId("hub+https://example.invalid/vault").withJWTId(UUID.randomUUID().toString())
                .withClaim("format", 8).withClaim("cipherCombo", "SIV_GCM").withClaim("shorteningThreshold", 220)
                .sign(Algorithm.HMAC256(rawKey()));
        Files.writeString(vault.resolve("vault.cryptomator"), token, StandardCharsets.US_ASCII);
        assertEquals(ErrorCode.UNSUPPORTED_FORMAT, authCode("old password here"));
    }

    @Test
    void otherVaultFormatIsUnsupported() throws Exception {
        String token = JWT.create().withKeyId("masterkeyfile:masterkey.cryptomator").withJWTId(UUID.randomUUID().toString())
                .withClaim("format", 9).withClaim("cipherCombo", "SIV_GCM").withClaim("shorteningThreshold", 220)
                .sign(Algorithm.HMAC256(rawKey()));
        Files.writeString(vault.resolve("vault.cryptomator"), token, StandardCharsets.US_ASCII);
        assertEquals(ErrorCode.UNSUPPORTED_FORMAT, authCode("old password here"));
    }

    @Test
    void configSignedWithAnotherKeyIsRejected() throws Exception {
        byte[] otherKey = new byte[64];
        RANDOM.nextBytes(otherKey);
        String token = JWT.create().withKeyId("masterkeyfile:masterkey.cryptomator").withJWTId(UUID.randomUUID().toString())
                .withClaim("format", 8).withClaim("cipherCombo", "SIV_GCM").withClaim("shorteningThreshold", 220)
                .sign(Algorithm.HMAC256(otherKey));
        Files.writeString(vault.resolve("vault.cryptomator"), token, StandardCharsets.US_ASCII);
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, authCode("old password here"));
    }

    @Test
    void garbageConfigIsUnsupported() throws Exception {
        Files.writeString(vault.resolve("vault.cryptomator"), "not.a.token", StandardCharsets.US_ASCII);
        assertEquals(ErrorCode.UNSUPPORTED_FORMAT, authCode("old password here"));
        Files.write(vault.resolve("vault.cryptomator"), new byte[]{1, 2, 3});
        assertEquals(ErrorCode.UNSUPPORTED_FORMAT, authCode("old password here"));
    }

    @Test
    void missingContentRootIsPayloadMissing() throws Exception {
        try (var walk = Files.walk(vault.resolve("d"))) {
            for (Path p : walk.sorted(java.util.Comparator.reverseOrder()).toList()) {
                Files.delete(p);
            }
        }
        assertEquals(ErrorCode.PAYLOAD_MISSING, authCode("old password here"));
    }

    @Test
    void commitRetryWithMatchingBackupSucceeds() throws Exception {
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        // Simulate a crash after the backup was written but before the move.
        byte[] live = Files.readAllBytes(vault.resolve("masterkey.cryptomator"));
        Files.write(VaultOps.backupFile(vault, op), live);
        vaults.rewrapCommit(vault, op, pw("new password here"));
        assertTrue(vaults.rewrapFinish(vault, op, pw("new password here"), pw("old password here")));
        assertFalse(Files.exists(VaultOps.backupFile(vault, op)));
    }

    @Test
    void commitRefusesABackupThatDiffersFromLive() throws Exception {
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        Files.writeString(VaultOps.backupFile(vault, op), "{}");
        byte[] live = Files.readAllBytes(vault.resolve("masterkey.cryptomator"));
        WorkerException e = assertThrows(WorkerException.class, () -> vaults.rewrapCommit(vault, op, pw("new password here")));
        assertEquals(ErrorCode.RECOVERY_REQUIRED, e.code());
        assertArrayEquals(live, Files.readAllBytes(vault.resolve("masterkey.cryptomator")), "live untouched");
    }

    @Test
    void commitWithWrongNewPasswordReplacesNothing() throws Exception {
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        byte[] live = Files.readAllBytes(vault.resolve("masterkey.cryptomator"));
        WorkerException e = assertThrows(WorkerException.class, () -> vaults.rewrapCommit(vault, op, pw("typo password")));
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, e.code());
        assertArrayEquals(live, Files.readAllBytes(vault.resolve("masterkey.cryptomator")));
        assertTrue(Files.exists(VaultOps.stagedFile(vault, op)));
        assertFalse(Files.exists(VaultOps.backupFile(vault, op)));
    }

    @Test
    void abortKeepsStagedFileWhenLiveDiffersFromBackup() throws Exception {
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        Files.writeString(VaultOps.backupFile(vault, op), "different");
        WorkerException e = assertThrows(WorkerException.class, () -> vaults.rewrapAbort(vault, op));
        assertEquals(ErrorCode.RECOVERY_REQUIRED, e.code());
        assertTrue(Files.exists(VaultOps.stagedFile(vault, op)));
    }

    @Test
    void abortAfterCommitIsRecoveryRequiredEvenWithoutStagedFile() throws Exception {
        // The commit moved the staged file over the live one, so no staged file is left. An
        // abort must not answer success: the old password no longer opens the vault.
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        vaults.rewrapCommit(vault, op, pw("new password here"));
        assertFalse(Files.exists(VaultOps.stagedFile(vault, op)));
        byte[] live = Files.readAllBytes(vault.resolve("masterkey.cryptomator"));
        WorkerException e = assertThrows(WorkerException.class, () -> vaults.rewrapAbort(vault, op));
        assertEquals(ErrorCode.RECOVERY_REQUIRED, e.code());
        assertArrayEquals(live, Files.readAllBytes(vault.resolve("masterkey.cryptomator")), "live untouched");
        assertTrue(Files.exists(VaultOps.backupFile(vault, op)), "backup kept");
        // Finishing still works afterwards.
        assertTrue(vaults.rewrapFinish(vault, op, pw("new password here"), pw("old password here")));
    }

    @Test
    void abortWithBackupEqualToLiveAndNoStagedFileDoesNothing() throws Exception {
        // A crash after the backup was written and before the move, then the staged file was
        // lost: the commit never happened, so abort has nothing to do and succeeds.
        String op = UUID.randomUUID().toString();
        byte[] live = Files.readAllBytes(vault.resolve("masterkey.cryptomator"));
        Files.write(VaultOps.backupFile(vault, op), live);
        vaults.rewrapAbort(vault, op);
        assertArrayEquals(live, Files.readAllBytes(vault.resolve("masterkey.cryptomator")));
        assertTrue(Files.exists(VaultOps.backupFile(vault, op)), "abort never deletes the backup");
    }

    @Test
    void finishRefusesWhenOldPasswordStillWorks() throws Exception {
        String op = UUID.randomUUID().toString();
        // Nothing committed: the live file still takes the old password.
        WorkerException e = assertThrows(WorkerException.class,
                () -> vaults.rewrapFinish(vault, op, pw("old password here"), pw("old password here")));
        assertEquals(ErrorCode.VERIFICATION_FAILED, e.code());
    }

    @Test
    void stagedFileIsAStandardKeyFileWithTheSameKey() throws Exception {
        String op = UUID.randomUUID().toString();
        byte[] before = rawKey();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        byte[] staged = Files.readAllBytes(VaultOps.stagedFile(vault, op));
        assertEquals(999, MasterkeyFiles.check(staged).version());
        try (Masterkey key = keys.load(staged, pw("new password here"))) {
            assertArrayEquals(before, key.getEncoded());
        }
    }
}
