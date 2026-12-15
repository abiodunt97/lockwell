package dev.lockwell.worker;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The spare copy of the key file (protocol sections 4.2, 4.3 and 4.8 to 4.11): it opens the vault
 * when the key file is gone, and it never outlives its password.
 */
class SpareKeyFileTest {

    private static final String OLD = "old password here";
    private static final String NEW = "new password here";

    private final MasterkeyFiles keys = new MasterkeyFiles(new SecureRandom());
    private final VaultOps vaults = new VaultOps(keys);

    @TempDir
    Path tmp;
    private Path vault;
    private Path live;
    private Path spare;
    private Path damaged;

    @BeforeEach
    void createVault() throws Exception {
        use(tmp.resolve("vault"));
        vaults.initialize(vault, OLD.toCharArray());
    }

    private void use(Path dir) {
        vault = dir;
        live = dir.resolve("masterkey.cryptomator");
        spare = dir.resolve("masterkey.cryptomator.lockwell-spare");
        damaged = dir.resolve("masterkey.cryptomator.lockwell-damaged");
    }

    /** Opens and closes the vault. Returns whether the key file had to be put back. */
    private boolean open(Path dir, String password) throws Exception {
        VaultOps.Opened opened = vaults.authenticate(dir, password.toCharArray());
        opened.fs().close();
        return opened.keyFileRestored();
    }

    private WorkerException refused(String password) {
        return assertThrows(WorkerException.class, () -> open(vault, password));
    }

    /** What {@link #accepts} found for a file's content and a password. Each check takes a key derivation. */
    private final Map<String, Boolean> accepted = new HashMap<>();

    private boolean accepts(Path keyFile, String password) throws Exception {
        if (!Files.exists(keyFile)) {
            return false;
        }
        String content = Files.readString(keyFile, StandardCharsets.ISO_8859_1);
        Boolean known = accepted.get(password + content);
        if (known == null) {
            known = keys.accepts(content.getBytes(StandardCharsets.ISO_8859_1), password.toCharArray());
            accepted.put(password + content, known);
        }
        return known;
    }

    @Test
    void aNewVaultHasASpare() throws Exception {
        assertArrayEquals(Files.readAllBytes(live), Files.readAllBytes(spare));
        assertFalse(open(vault, OLD), "nothing to put back");
        assertFalse(Files.exists(damaged));
    }

    @Test
    void aMissingOrDamagedKeyFileIsPutBack() throws Exception {
        byte[] good = Files.readAllBytes(live);
        Map<String, byte[]> cases = Map.of(
                "empty", new byte[0],
                "zeros", new byte[good.length],
                "cut short", java.util.Arrays.copyOf(good, good.length / 2),
                "too large", new byte[MasterkeyFiles.MAX_FILE_BYTES + 1]);
        for (Map.Entry<String, byte[]> c : cases.entrySet()) {
            Files.deleteIfExists(damaged);
            Files.write(live, c.getValue());
            // A wrong password changes nothing and is answered as ever.
            assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, refused("wrong password").code(), c.getKey());
            assertArrayEquals(c.getValue(), Files.readAllBytes(live), c.getKey());
            assertFalse(Files.exists(damaged), c.getKey());

            assertTrue(open(vault, OLD), c.getKey());
            assertArrayEquals(good, Files.readAllBytes(live), c.getKey());
            assertArrayEquals(good, Files.readAllBytes(spare), c.getKey());
            if (c.getValue().length == 0) {
                assertFalse(Files.exists(damaged), "an empty file isn't worth keeping");
            } else {
                assertArrayEquals(c.getValue(), Files.readAllBytes(damaged), c.getKey());
            }
            assertFalse(open(vault, OLD), "only once");
        }
        Files.delete(live);
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, refused("wrong password").code());
        assertFalse(Files.exists(live));
        assertTrue(open(vault, OLD));
        assertArrayEquals(good, Files.readAllBytes(live));
    }

    @Test
    void withoutAUsableSpareTheAnswersStayAsTheyWere() throws Exception {
        byte[] good = Files.readAllBytes(live);
        Files.delete(spare);
        Files.writeString(live, "{");
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, refused(OLD).code());
        Files.delete(live);
        assertEquals(ErrorCode.PAYLOAD_MISSING, refused(OLD).code());
        Files.writeString(spare, "not a key file");
        assertEquals(ErrorCode.PAYLOAD_MISSING, refused(OLD).code());

        // The spare of another vault opens with the same password and isn't this vault's key.
        Path other = tmp.resolve("other");
        vaults.initialize(other, OLD.toCharArray());
        Files.copy(other.resolve("masterkey.cryptomator"), spare, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, refused(OLD).code());
        assertFalse(Files.exists(live), "another vault's key is never put in place");

        // A key file from a newer program is left alone, whatever the spare says.
        Files.write(spare, good);
        Files.writeString(live, new String(good, StandardCharsets.UTF_8).replace("999", "1000"));
        byte[] newer = Files.readAllBytes(live);
        assertEquals(ErrorCode.UNSUPPORTED_FORMAT, refused(OLD).code());
        assertArrayEquals(newer, Files.readAllBytes(live));
    }

    /** Another program changed the password, or a byte of the wrapped key is wrong: it can't be told which. */
    @Test
    void aKeyFileThatRefusesThePasswordIsNeverReplaced() throws Exception {
        byte[] good = Files.readAllBytes(live);
        Files.write(live, keys.changePassword(good, OLD.toCharArray(), NEW.toCharArray()));
        byte[] changed = Files.readAllBytes(live);
        WorkerException e = refused(OLD);
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, e.code());
        assertTrue(e.getMessage().contains("spare copy") && e.getMessage().contains("recovery runbook"), e.getMessage());
        assertArrayEquals(changed, Files.readAllBytes(live));
        assertArrayEquals(good, Files.readAllBytes(spare));
        assertFalse(Files.exists(damaged));
        // A spare that can't be read never changes the answer.
        HookedStorage storage = new HookedStorage();
        storage.beforeOpen = path -> {
            if (path.endsWith("masterkey.cryptomator.lockwell-spare")) {
                throw new java.nio.file.AccessDeniedException(path.toString());
            }
        };
        e = assertThrows(WorkerException.class, () -> open(storage.path(vault), OLD));
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, e.code());
        assertFalse(e.getMessage().contains("spare"));
        // A password neither of them takes gets the usual message.
        assertFalse(refused("wrong password").getMessage().contains("spare"));
        assertFalse(open(vault, NEW));
    }

    @Test
    void aReadWriteMountRefreshesTheSpare() throws Exception {
        VaultOps.Opened opened = vaults.authenticate(vault, OLD.toCharArray());
        Session session = new Session("0".repeat(32), vault, opened);
        try {
            Files.delete(spare);
            VaultOps.refreshSpareBestEffort(session);
            assertArrayEquals(Files.readAllBytes(live), Files.readAllBytes(spare), "a missing one is written");
            Files.writeString(spare, "something else");
            VaultOps.refreshSpareBestEffort(session);
            assertArrayEquals(Files.readAllBytes(live), Files.readAllBytes(spare), "one that differs is replaced");

            // The key file isn't the one the password was checked against any more: hands off.
            Files.delete(spare);
            Files.write(live, keys.changePassword(Files.readAllBytes(live), OLD.toCharArray(), NEW.toCharArray()));
            VaultOps.refreshSpareBestEffort(session);
            assertFalse(Files.exists(spare));
            Files.delete(live);
            VaultOps.refreshSpareBestEffort(session);
            assertFalse(Files.exists(spare));
        } finally {
            opened.fs().close();
        }
    }

    @Test
    void aPasswordChangeReplacesTheSpare() throws Exception {
        String op = UUID.randomUUID().toString();
        Files.writeString(damaged, "an old key file that was damaged");
        vaults.rewrapStage(vault, op, OLD.toCharArray(), NEW.toCharArray());
        assertTrue(accepts(spare, OLD));
        vaults.rewrapCommit(vault, op, NEW.toCharArray());
        assertFalse(Files.exists(spare), "no spare with the old password next to the new key file");
        assertTrue(vaults.rewrapFinish(vault, op, NEW.toCharArray(), OLD.toCharArray()));
        assertArrayEquals(Files.readAllBytes(live), Files.readAllBytes(spare));
        assertTrue(accepts(spare, NEW));
        assertFalse(accepts(spare, OLD));
        assertFalse(Files.exists(damaged), "nothing that once had the old password is left");
        Files.delete(live);
        assertTrue(open(vault, NEW));
    }

    @Test
    void anAbortLeavesNoSpareThatDiffers() throws Exception {
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, OLD.toCharArray(), NEW.toCharArray());
        vaults.rewrapAbort(vault, op);
        assertArrayEquals(Files.readAllBytes(live), Files.readAllBytes(spare), "an untouched spare stays");

        byte[] good = Files.readAllBytes(live);
        vaults.rewrapStage(vault, op, OLD.toCharArray(), NEW.toCharArray());
        Files.write(spare, keys.changePassword(good, OLD.toCharArray(), "an even older one".toCharArray()));
        vaults.rewrapAbort(vault, op);
        assertFalse(Files.exists(spare));
        assertArrayEquals(good, Files.readAllBytes(live));
    }

    /** With a live key file that opens nothing, the staged file or the spare may be the last one that does. */
    @Test
    void anAbortWithADamagedKeyFileKeepsEveryOther() throws Exception {
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, OLD.toCharArray(), NEW.toCharArray());
        Files.write(live, new byte[300]);
        assertEquals(ErrorCode.RECOVERY_REQUIRED, assertThrows(WorkerException.class, () -> vaults.rewrapAbort(vault, op)).code());
        assertTrue(accepts(spare, OLD));
        assertTrue(accepts(VaultOps.stagedFile(vault, op), NEW));
        // Opening it first, as recovery does, puts the spare back, and the abort goes through.
        assertTrue(open(vault, OLD));
        vaults.rewrapAbort(vault, op);
        assertFalse(open(vault, OLD));
    }

    /** A live key file lost between the stage and the commit. Either password still finds its way. */
    @Test
    void aKeyFileLostDuringAChangeIsRecoveredEitherWay() throws Exception {
        String op = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, op, OLD.toCharArray(), NEW.toCharArray());
        Files.delete(live);
        byte[] staged = Files.readAllBytes(VaultOps.stagedFile(vault, op));
        // The 2 passwords the other way round: nothing changes.
        WorkerException e = assertThrows(WorkerException.class,
                () -> vaults.rewrapFinish(vault, op, OLD.toCharArray(), NEW.toCharArray()));
        assertEquals(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, e.code());
        assertFalse(Files.exists(live));
        assertTrue(accepts(spare, OLD), "the spare stays until the staged file has opened the vault");
        assertTrue(vaults.rewrapFinish(vault, op, NEW.toCharArray(), OLD.toCharArray()));
        assertArrayEquals(staged, Files.readAllBytes(live));
        assertArrayEquals(staged, Files.readAllBytes(spare));

        String second = UUID.randomUUID().toString();
        vaults.rewrapStage(vault, second, NEW.toCharArray(), OLD.toCharArray());
        Files.delete(live);
        assertTrue(open(vault, NEW), "the current password puts the spare back");
        assertEquals(Map.of("live", true, "staged", "differs", "backup", "missing"), vaults.rewrapStatus(vault, second));
        vaults.rewrapAbort(vault, second);
        assertFalse(open(vault, NEW));
    }

    /** Stops the worker: nothing after it runs, not even what cleans up after an {@link IOException}. */
    private static final class Stop extends Error {
        Stop() {
            super("stop", null, false, false);
        }
    }

    @FunctionalInterface
    private interface Step {
        void run(Path hooked) throws Exception;
    }

    /** Runs {@code step} and stops it before its {@code n}th change of the storage. True if it stopped. */
    private boolean stopBefore(int n, boolean replacesInTwoSteps, Step step) throws Exception {
        HookedStorage storage = new HookedStorage();
        AtomicInteger changes = new AtomicInteger();
        storage.replacesInTwoSteps = replacesInTwoSteps;
        storage.beforeChange = path -> {
            if (changes.incrementAndGet() == n) {
                throw new Stop();
            }
        };
        try {
            step.run(storage.path(vault));
            return false;
        } catch (Stop e) {
            return true;
        }
    }

    /** What must hold whenever the worker can stop. */
    private void checkKeyFiles(String op, String at) throws Exception {
        Path staged = VaultOps.stagedFile(vault, op);
        Path backup = VaultOps.backupFile(vault, op);
        if (Files.exists(live)) {
            assertTrue(accepts(live, OLD) || accepts(live, NEW), at + ": the live key file opens");
            if (Files.exists(spare)) {
                assertArrayEquals(Files.readAllBytes(live), Files.readAllBytes(spare), at + ": a spare never differs from the live key file");
            }
        } else {
            assertTrue(accepts(staged, NEW) || accepts(backup, OLD) || accepts(spare, OLD) || accepts(spare, NEW),
                    at + ": some key file opens");
        }
    }

    /**
     * Recovers the way the controller does (crates/operations/src/rewrap.rs): the key files say
     * whether the change was committed. Returns the password that opens the vault afterwards.
     */
    private String recover(String op, boolean finishing) throws Exception {
        Map<String, Object> status = vaults.rewrapStatus(vault, op);
        boolean committed;
        if (!(boolean) status.get("live")) {
            committed = status.get("backup").equals("missing");
        } else if (!status.get("staged").equals("missing")) {
            committed = status.get("staged").equals("sameAsLive");
        } else if (!status.get("backup").equals("missing")) {
            committed = status.get("backup").equals("differs");
        } else {
            committed = finishing;
        }
        if (committed) {
            assertTrue(vaults.rewrapFinish(vault, op, NEW.toCharArray(), OLD.toCharArray()));
            return NEW;
        }
        vaults.rewrapAbort(vault, op);
        return OLD;
    }

    private void checkRecovered(String op, String password, String at) throws Exception {
        assertFalse(Files.exists(VaultOps.stagedFile(vault, op)), at);
        assertFalse(Files.exists(VaultOps.backupFile(vault, op)), at);
        assertFalse(open(vault, password), at);
        assertFalse(accepts(live, password.equals(OLD) ? NEW : OLD), at);
        if (password.equals(NEW)) {
            assertArrayEquals(Files.readAllBytes(live), Files.readAllBytes(spare), at + ": a finished change has its spare");
            try (var files = Files.list(vault)) {
                for (Path file : files.filter(p -> p.getFileName().toString().startsWith("masterkey")).toList()) {
                    assertFalse(accepts(file, OLD), at + ": " + file.getFileName() + " still takes the old password");
                }
            }
        }
    }

    private int vaultCount;

    /** Goes on with a fresh copy of the vault in {@code template}. */
    private void useCopyOf(Path template) throws IOException {
        use(tmp.resolve("vault" + ++vaultCount));
        try (var all = Files.walk(template)) {
            for (Path from : all.toList()) {
                Files.copy(from, vault.resolve(template.relativize(from).toString()));
            }
        }
    }

    /**
     * Stops a password change before every single change it makes to the storage, on storage that
     * replaces a file in 1 step and in 2. A key file that opens is always there, and no spare with
     * the old password next to the new key file. Recovery then ends with exactly 1 password.
     */
    @Test
    void aStopAnywhereInAPasswordChangeIsSafe() throws Exception {
        String op = UUID.randomUUID().toString();
        Path staged = vault;
        vaults.rewrapStage(staged, op, OLD.toCharArray(), NEW.toCharArray());
        useCopyOf(staged);
        Path committed = vault;
        vaults.rewrapCommit(committed, op, NEW.toCharArray());
        for (boolean twoSteps : new boolean[] {false, true}) {
            int stops = 0;
            for (int n = 1; ; n++) {
                useCopyOf(staged);
                String at = "commit, change " + n + (twoSteps ? ", 2 steps" : "");
                boolean stopped = stopBefore(n, twoSteps, dir -> vaults.rewrapCommit(dir, op, NEW.toCharArray()));
                checkKeyFiles(op, at);
                checkRecovered(op, recover(op, false), at);
                if (!stopped) {
                    break;
                }
                stops++;
            }
            assertTrue(stops >= 4, "the backup, its rename, the spare and the replace: " + stops);
            stops = 0;
            for (int n = 1; ; n++) {
                useCopyOf(committed);
                String at = "finish, change " + n + (twoSteps ? ", 2 steps" : "");
                boolean stopped = stopBefore(n, twoSteps,
                        dir -> assertTrue(vaults.rewrapFinish(dir, op, NEW.toCharArray(), OLD.toCharArray())));
                checkKeyFiles(op, at);
                assertFalse(accepts(spare, OLD), at);
                assertEquals(NEW, recover(op, true), at);
                checkRecovered(op, NEW, at);
                if (!stopped) {
                    break;
                }
                stops++;
            }
            assertTrue(stops >= 3, "the backup, the new spare and its rename: " + stops);
        }
    }

    /** The same for putting the spare back: whenever it stops, the next try with the password works. */
    @Test
    void aStopWhileTheSpareIsPutBackIsSafe() throws Exception {
        byte[] good = Files.readAllBytes(live);
        for (byte[] broken : new byte[][] {null, new byte[0], new byte[200]}) {
            for (int n = 1; ; n++) {
                if (broken == null) {
                    Files.deleteIfExists(live);
                } else {
                    Files.write(live, broken);
                }
                boolean stopped = stopBefore(n, false, dir -> vaults.authenticate(dir, OLD.toCharArray()).fs().close());
                assertArrayEquals(good, Files.readAllBytes(spare), "the spare stays");
                open(vault, OLD);
                assertArrayEquals(good, Files.readAllBytes(live));
                if (!stopped) {
                    break;
                }
            }
        }
        assertArrayEquals(new byte[200], Files.readAllBytes(damaged));
    }
}
