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
    void abortWithBackupEqualToLiveDeletesTheBackup() throws Exception {
        // A crash after the backup was written and before the move, then the staged file was
        // lost: the commit never happened. The backup is a byte for byte copy of the live key
        // file, so deleting it loses nothing, and keeping it would leave a second key file
        // that opens with this password for good.
        String op = UUID.randomUUID().toString();
        byte[] live = Files.readAllBytes(vault.resolve("masterkey.cryptomator"));
        Files.write(VaultOps.backupFile(vault, op), live);
        Path temp = vault.resolve(VaultOps.backupFile(vault, op).getFileName() + Fs.TEMP_SUFFIX);
        Files.write(temp, new byte[] {1, 2});
        vaults.rewrapAbort(vault, op);
        assertArrayEquals(live, Files.readAllBytes(vault.resolve("masterkey.cryptomator")));
        assertFalse(Files.exists(VaultOps.backupFile(vault, op)), "the backup equal to the live file is gone");
        assertFalse(Files.exists(temp), "a partly written backup is gone too");
    }

    private java.util.Map<String, Object> status(String op) throws WorkerException {
        return vaults.rewrapStatus(vault, op);
    }

    @Test
    void statusReportsTheKeyFilesOfTheChange() throws Exception {
        String op = UUID.randomUUID().toString();
        assertEquals(java.util.Map.of("live", true, "staged", "missing", "backup", "missing"), status(op));
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        assertEquals(java.util.Map.of("live", true, "staged", "differs", "backup", "missing"), status(op));
        Files.write(VaultOps.backupFile(vault, op), Files.readAllBytes(vault.resolve("masterkey.cryptomator")));
        assertEquals(java.util.Map.of("live", true, "staged", "differs", "backup", "sameAsLive"), status(op));
        vaults.rewrapCommit(vault, op, pw("new password here"));
        assertEquals(java.util.Map.of("live", true, "staged", "missing", "backup", "differs"), status(op));
        assertTrue(vaults.rewrapFinish(vault, op, pw("new password here"), pw("old password here")));
        assertEquals(java.util.Map.of("live", true, "staged", "missing", "backup", "missing"), status(op));
        Files.delete(vault.resolve("masterkey.cryptomator"));
        assertEquals(java.util.Map.of("live", false, "staged", "missing", "backup", "missing"), status(op));
    }

    @Test
    void finishRefusesAChangeThatWasNotCommittedWhicheverPasswordOpensIt() throws Exception {
        // The passwords entered the other way round before the commit: the live key file
        // accepts the one given as new and rejects the one given as old. The files show the
        // commit never happened, so nothing is finished and nothing is deleted.
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        byte[] live = Files.readAllBytes(vault.resolve("masterkey.cryptomator"));
        for (boolean withBackup : new boolean[] {false, true}) {
            if (withBackup) {
                Files.write(VaultOps.backupFile(vault, op), live);
            }
            WorkerException e = assertThrows(WorkerException.class,
                    () -> vaults.rewrapFinish(vault, op, pw("old password here"), pw("new password here")));
            assertEquals(ErrorCode.RECOVERY_REQUIRED, e.code());
            assertArrayEquals(live, Files.readAllBytes(vault.resolve("masterkey.cryptomator")));
            assertTrue(Files.exists(VaultOps.stagedFile(vault, op)), "the staged file is kept");
            assertEquals(withBackup, Files.exists(VaultOps.backupFile(vault, op)));
        }
        vaults.rewrapAbort(vault, op);
        vaults.authenticate(vault, pw("old password here")).fs().close();
    }

    @Test
    void abortPutsTheBackupBackWhenAReplaceLeftNoLiveKeyFile() throws Exception {
        // FAT, exFAT and some SMB servers replace by deleting the target first. A stop in
        // between leaves the staged file and the backup, and no live key file.
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        byte[] live = Files.readAllBytes(vault.resolve("masterkey.cryptomator"));
        Files.write(VaultOps.backupFile(vault, op), live);
        Files.delete(vault.resolve("masterkey.cryptomator"));
        WorkerException e = assertThrows(WorkerException.class,
                () -> vaults.rewrapFinish(vault, op, pw("new password here"), pw("old password here")));
        assertEquals(ErrorCode.RECOVERY_REQUIRED, e.code(), "the replace never finished");
        assertFalse(Files.exists(vault.resolve("masterkey.cryptomator")));
        vaults.rewrapAbort(vault, op);
        assertArrayEquals(live, Files.readAllBytes(vault.resolve("masterkey.cryptomator")));
        assertFalse(Files.exists(VaultOps.stagedFile(vault, op)));
        assertFalse(Files.exists(VaultOps.backupFile(vault, op)));
        vaults.authenticate(vault, pw("old password here")).fs().close();
    }

    @Test
    void theOnlyKeyFileLeftIsNeverDeleted() throws Exception {
        // No live key file and no backup: the staged file is the only key file. Abort keeps
        // it. Finish puts a copy of it at the live name, checks it and only then deletes it.
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        Files.delete(vault.resolve("masterkey.cryptomator"));
        WorkerException e = assertThrows(WorkerException.class, () -> vaults.rewrapAbort(vault, op));
        assertEquals(ErrorCode.RECOVERY_REQUIRED, e.code());
        assertTrue(Files.exists(VaultOps.stagedFile(vault, op)));
        byte[] staged = Files.readAllBytes(VaultOps.stagedFile(vault, op));
        assertTrue(vaults.rewrapFinish(vault, op, pw("new password here"), pw("old password here")));
        assertArrayEquals(staged, Files.readAllBytes(vault.resolve("masterkey.cryptomator")));
        assertFalse(Files.exists(VaultOps.stagedFile(vault, op)));
        vaults.authenticate(vault, pw("new password here")).fs().close();
    }

    @Test
    void commitAfterAPartlyWrittenBackupStillWorks() throws Exception {
        // A stop while the backup was being written leaves only its temporary file, never a
        // partly written backup that would block both commit and abort.
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        Path temp = vault.resolve(VaultOps.backupFile(vault, op).getFileName() + Fs.TEMP_SUFFIX);
        Files.write(temp, new byte[] {1, 2, 3});
        vaults.rewrapCommit(vault, op, pw("new password here"));
        assertFalse(Files.exists(temp));
        assertTrue(vaults.rewrapFinish(vault, op, pw("new password here"), pw("old password here")));
        assertFalse(Files.exists(VaultOps.backupFile(vault, op)));
    }

    @Test
    void finishDeletesKeyFilesLeftByOtherChanges() throws Exception {
        byte[] live = Files.readAllBytes(vault.resolve("masterkey.cryptomator"));
        String earlier = UUID.randomUUID().toString();
        Path[] leftovers = {
                VaultOps.backupFile(vault, earlier),
                VaultOps.stagedFile(vault, earlier),
                vault.resolve(VaultOps.stagedFile(vault, earlier).getFileName() + Fs.TEMP_SUFFIX),
        };
        for (Path leftover : leftovers) {
            Files.write(leftover, live);
        }
        Path unrelated = vault.resolve("masterkey.cryptomator.lockwell-old-not-an-id");
        Files.writeString(unrelated, "kept");

        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, pw("old password here"), pw("new password here"));
        vaults.rewrapCommit(vault, op, pw("new password here"));
        assertTrue(vaults.rewrapFinish(vault, op, pw("new password here"), pw("old password here")));
        for (Path leftover : leftovers) {
            assertFalse(Files.exists(leftover), leftover.getFileName().toString());
        }
        assertTrue(Files.exists(unrelated), "only names Lockwell writes are deleted");
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, authCode("old password here"));
    }

    @Test
    void leftoverKeyFileNames() {
        String prefix = "masterkey.cryptomator";
        String id = "8c3e7ab9-5f94-4b76-a0a5-786cba9888bd";
        assertTrue(VaultOps.isLeftoverKeyFile(prefix + ".lockwell-old-" + id, prefix));
        assertTrue(VaultOps.isLeftoverKeyFile(prefix + ".lockwell-new-" + id, prefix));
        assertTrue(VaultOps.isLeftoverKeyFile(prefix + ".lockwell-new-" + id + ".lockwell-tmp", prefix));
        assertFalse(VaultOps.isLeftoverKeyFile(prefix, prefix));
        assertFalse(VaultOps.isLeftoverKeyFile(prefix + ".lockwell-old-" + id + ".bak", prefix));
        assertFalse(VaultOps.isLeftoverKeyFile(prefix + ".lockwell-old-", prefix));
        assertFalse(VaultOps.isLeftoverKeyFile("vault.cryptomator", prefix));
    }

    @Test
    void writeNewAtomicNeverReplacesAndNeverLeavesAPartFile() throws Exception {
        Path file = tmp.resolve("atomic.bin");
        Files.write(tmp.resolve("atomic.bin" + Fs.TEMP_SUFFIX), new byte[] {9});
        Fs.writeNewAtomic(file, new byte[] {1, 2, 3});
        assertArrayEquals(new byte[] {1, 2, 3}, Files.readAllBytes(file));
        assertFalse(Files.exists(tmp.resolve("atomic.bin" + Fs.TEMP_SUFFIX)));
        assertThrows(java.nio.file.FileAlreadyExistsException.class, () -> Fs.writeNewAtomic(file, new byte[] {4}));
        assertArrayEquals(new byte[] {1, 2, 3}, Files.readAllBytes(file));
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
