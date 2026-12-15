package dev.lockwell.worker;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.text.Normalizer;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * End-to-end tests: each test starts the shaded jar as a child process with the controller's
 * hardening flags and talks the protocol over pipes. Run with {@code mvn verify}.
 */
class WorkerEndToEndIT {

    private static final String PASSWORD = "Zebra-Quokka 8842 \u00fcnique";
    private static final String NEW_PASSWORD = "Lantern-Orchid 5531 n\u00e9w";
    private static final HexFormat HEX = HexFormat.of();
    private static final FileTime FILE_TIME = FileTime.from(Instant.parse("2021-03-04T05:06:07.123Z"));
    private static final FileTime DIR_TIME = FileTime.from(Instant.parse("2020-01-02T03:04:05.678Z"));

    @TempDir
    Path tmp;

    private WorkerProcess start() throws IOException {
        Path err = tmp.resolve("jvm-errors");
        Files.createDirectories(err);
        return new WorkerProcess(err);
    }

    private static Map<String, Object> f(Object... kv) {
        Map<String, Object> map = new java.util.LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            map.put((String) kv[i], kv[i + 1]);
        }
        return map;
    }

    private static String initialize(WorkerProcess w, Path vaultDir, String password) throws Exception {
        WorkerProcess.Response r = w.call("initialize", f("vaultDir", vaultDir.toString(), "password", password));
        assertTrue(r.ok(), () -> "initialize failed: " + r.code() + " " + r.message());
        return (String) r.result().get("engineVaultId");
    }

    private static String authenticate(WorkerProcess w, Path vaultDir, String password) throws Exception {
        WorkerProcess.Response r = w.call("authenticate", f("vaultDir", vaultDir.toString(), "password", password));
        assertTrue(r.ok(), () -> "authenticate failed: " + r.code() + " " + r.message());
        return (String) r.result().get("handle");
    }

    private static void assertError(WorkerProcess.Response r, String code) {
        assertFalse(r.ok(), () -> "expected " + code + " but got ok " + r.result());
        assertEquals(code, r.code(), () -> "message: " + r.message());
    }

    // ------------------------------------------------------------------ hello and basics

    @Test
    void helloReportsProtocolAndCapabilities() throws Exception {
        try (WorkerProcess w = start()) {
            WorkerProcess.Response r = w.call("hello");
            assertTrue(r.ok());
            assertEquals(1L, r.result().get("protocolVersion"));
            assertEquals("cryptomator-v8", r.result().get("engine"));
            assertEquals("cryptofs 2.12.1", r.result().get("engineVersion"));
            assertTrue(((String) r.result().get("javaVersion")).startsWith("25"));
            @SuppressWarnings("unchecked")
            Map<String, Object> caps = (Map<String, Object>) r.result().get("capabilities");
            for (String cap : List.of("initialize", "authenticate", "importTree", "listTree", "exportTree", "rewrap", "auditVault",
                    "mountActivity", "failedWrites", "readOnlySwitch", "skipDamaged")) {
                assertEquals(true, caps.get(cap), cap);
            }
            List<?> providers = (List<?>) caps.get("mountProviders");
            assertEquals(!providers.isEmpty(), caps.get("mount"));
            if (!Files.exists(Path.of("C:\\Program Files (x86)\\WinFsp\\bin\\winfsp-x64.dll"))
                    && System.getProperty("os.name").startsWith("Windows")) {
                assertEquals(false, caps.get("mount"), "WinFsp isn't installed, so mount must be false");
            }
        }
    }

    @Test
    void initializeCreatesAStandardVaultLayout() throws Exception {
        Path vault = tmp.resolve("pkg").resolve("vault");
        Files.createDirectories(vault.getParent());
        try (WorkerProcess w = start()) {
            String id = initialize(w, vault, PASSWORD);
            assertTrue(id.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), id);
            assertTrue(Files.isRegularFile(vault.resolve("vault.cryptomator")));
            assertTrue(Files.isRegularFile(vault.resolve("masterkey.cryptomator")));
            assertTrue(Files.isDirectory(vault.resolve("d")));
            Map<String, Object> keyFile = TestJson.object(Files.readString(vault.resolve("masterkey.cryptomator")));
            assertEquals(999L, keyFile.get("version"));
            assertEquals(32768L, keyFile.get("scryptCostParam"));
            assertEquals(8L, keyFile.get("scryptBlockSize"));
            // The vault config is a compact JWT whose payload carries the same id as jti.
            String token = Files.readString(vault.resolve("vault.cryptomator"), StandardCharsets.US_ASCII);
            String[] parts = token.split("\\.");
            assertEquals(3, parts.length);
            Map<String, Object> header = TestJson.object(new String(java.util.Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8));
            Map<String, Object> payload = TestJson.object(new String(java.util.Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
            assertEquals("masterkeyfile:masterkey.cryptomator", header.get("kid"));
            assertEquals(id, payload.get("jti"));
            assertEquals(8L, payload.get("format"));
            assertEquals("SIV_GCM", payload.get("cipherCombo"));
            assertEquals(220L, payload.get("shorteningThreshold"));

            assertError(w.call("initialize", f("vaultDir", vault.toString(), "password", PASSWORD)), "DESTINATION_EXISTS");
            assertError(w.call("initialize", f("vaultDir", tmp.resolve("missing").resolve("vault").toString(), "password", PASSWORD)),
                    "INVALID_SELECTION");
            assertError(w.call("initialize", f("vaultDir", "relative\\vault", "password", PASSWORD)), "PATH_UNSAFE");
            assertError(w.call("initialize", f("vaultDir", tmp.resolve("x").toString(), "password", "")), "PROTOCOL");
        }
    }

    @Test
    void authenticateRightAndWrongPassword() throws Exception {
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            String id = initialize(w, vault, PASSWORD);
            WorkerProcess.Response wrong = w.call("authenticate", f("vaultDir", vault.toString(), "password", "not the password"));
            assertError(wrong, "AUTH_FAILED_OR_KEY_METADATA_INVALID");
            WorkerProcess.Response right = w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD));
            assertTrue(right.ok());
            assertEquals(id, right.result().get("engineVaultId"));
            String handle = (String) right.result().get("handle");
            assertTrue(handle.matches("[0-9a-f]{32}"));
            // The same vault can't be opened twice in one worker.
            assertError(w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD)), "ITEM_BUSY");
            assertTrue(w.call("close", f("handle", handle)).ok());
            assertError(w.call("listTree", f("handle", handle)), "PROTOCOL");
            assertError(w.call("authenticate", f("vaultDir", tmp.resolve("nope").toString(), "password", PASSWORD)), "PAYLOAD_MISSING");
            Files.delete(vault.resolve("vault.cryptomator"));
            assertError(w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD)), "PAYLOAD_MISSING");
        }
    }

    @Test
    void nfdPasswordUnlocksAVaultCreatedWithNfc() throws Exception {
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, Normalizer.normalize(PASSWORD, Normalizer.Form.NFC));
            String handle = authenticate(w, vault, Normalizer.normalize(PASSWORD, Normalizer.Form.NFD));
            assertTrue(w.call("close", f("handle", handle)).ok());
        }
    }

    // ------------------------------------------------------------------ import, list, export

    @Test
    void importListExportRoundTrip() throws Exception {
        Path source = tmp.resolve("source");
        Map<String, byte[]> expectedFiles = new TreeMap<>();
        List<String> expectedDirs = new ArrayList<>();
        buildSourceTree(source, expectedFiles, expectedDirs);
        Path vault = tmp.resolve("vault");
        Path dest = tmp.resolve("restored");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);

            WorkerProcess.Response imported = w.call("importTree", f("handle", handle, "sourceRoot", source.toString()));
            assertTrue(imported.ok(), () -> imported.code() + " " + imported.message());
            assertEquals((long) expectedFiles.size(), imported.result().get("files"));
            assertEquals((long) expectedDirs.size(), imported.result().get("dirs"));
            long totalBytes = expectedFiles.values().stream().mapToLong(b -> b.length).sum();
            assertEquals(totalBytes, imported.result().get("bytes"));
            List<Map<String, Object>> progress = imported.events("progress");
            assertFalse(progress.isEmpty(), "at least one progress event");
            for (Map<String, Object> p : progress) {
                assertEquals(0L, p.get("filesTotal"));
                assertEquals(0L, p.get("bytesTotal"));
                assertTrue((Long) p.get("bytesDone") <= totalBytes);
            }
            assertEntriesMatch(imported.events("entry"), expectedFiles, expectedDirs, true);
            for (Map<String, Object> e : imported.events("entry")) {
                assertTrue(e.containsKey("mtimeMs"), "mtimeMs present");
            }

            WorkerProcess.Response listed = w.call("listTree", f("handle", handle, "hashes", true));
            assertTrue(listed.ok());
            assertEntriesMatch(listed.events("entry"), expectedFiles, expectedDirs, true);
            for (Map<String, Object> e : listed.events("entry")) {
                if (e.get("kind").equals("file")) {
                    assertEquals(FILE_TIME.toMillis(), e.get("mtimeMs"), "file mtime restored in vault");
                } else {
                    assertEquals(DIR_TIME.toMillis(), e.get("mtimeMs"), "dir mtime restored in vault");
                }
            }
            WorkerProcess.Response listedNoHash = w.call("listTree", f("handle", handle));
            assertTrue(listedNoHash.ok());
            assertEntriesMatch(listedNoHash.events("entry"), expectedFiles, expectedDirs, false);

            WorkerProcess.Response exported = w.call("exportTree", f("handle", handle, "destRoot", dest.toString()));
            assertTrue(exported.ok(), () -> exported.code() + " " + exported.message());
            assertEntriesMatch(exported.events("entry"), expectedFiles, expectedDirs, true);
            assertError(w.call("exportTree", f("handle", handle, "destRoot", dest.toString())), "DESTINATION_EXISTS");
            assertTrue(w.call("close", f("handle", handle)).ok());
        }
        // Byte comparison of every restored file, by NFC name.
        Map<String, byte[]> restored = new TreeMap<>();
        List<String> restoredDirs = new ArrayList<>();
        readTree(dest, "", restored, restoredDirs);
        assertEquals(expectedFiles.keySet(), restored.keySet());
        for (Map.Entry<String, byte[]> e : expectedFiles.entrySet()) {
            assertArrayEquals(e.getValue(), restored.get(e.getKey()), e.getKey());
        }
        assertEquals(new java.util.TreeSet<>(expectedDirs), new java.util.TreeSet<>(restoredDirs));
        for (String rel : expectedFiles.keySet()) {
            assertEquals(FILE_TIME.toMillis(), Files.getLastModifiedTime(dest.resolve(rel)).toMillis(), rel);
        }
        for (String rel : expectedDirs) {
            assertEquals(DIR_TIME.toMillis(), Files.getLastModifiedTime(dest.resolve(rel)).toMillis(), rel);
        }
        // NFD source names come back in NFC.
        assertTrue(Files.exists(dest.resolve("Caf\u00e9 r\u00e9sum\u00e9.txt")));
    }

    @Test
    void importIntoNonEmptyVaultIsRefused() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.writeString(source.resolve("one.txt"), "one");
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);
            assertTrue(w.call("importTree", f("handle", handle, "sourceRoot", source.toString())).ok());
            assertError(w.call("importTree", f("handle", handle, "sourceRoot", source.toString())), "DESTINATION_EXISTS");
            assertError(w.call("importTree", f("handle", handle, "sourceRoot", tmp.resolve("absent").toString())), "INVALID_SELECTION");
            assertError(w.call("importTree", f("handle", "0123456789abcdef0123456789abcdef", "sourceRoot", source.toString())), "PROTOCOL");
            assertError(w.call("importTree", f("handle", "not-a-handle", "sourceRoot", source.toString())), "PROTOCOL");
        }
    }

    @Test
    void junctionInSourceIsRefusedAndItsTargetUntouched() throws Exception {
        assumeTrue(System.getProperty("os.name").startsWith("Windows"), "junctions exist on Windows only");
        Path outside = tmp.resolve("outside");
        Files.createDirectories(outside);
        Path precious = outside.resolve("precious.txt");
        Files.writeString(precious, "don't touch");
        FileTime before = Files.getLastModifiedTime(precious);
        Path source = tmp.resolve("source");
        Files.createDirectories(source.resolve("a-dir"));
        Files.writeString(source.resolve("a-dir").resolve("file.txt"), "normal");
        Path junction = source.resolve("b-junction");
        Process mklink = new ProcessBuilder("cmd", "/c", "mklink", "/J", junction.toString(), outside.toString())
                .redirectErrorStream(true).start();
        mklink.getInputStream().readAllBytes();
        assertTrue(mklink.waitFor(30, TimeUnit.SECONDS));
        assertEquals(0, mklink.exitValue(), "mklink /J failed");
        BasicFileAttributes attrs = Files.readAttributes(junction, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        assertTrue(attrs.isOther(), "a junction reads as isOther()");

        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);
            WorkerProcess.Response r = w.call("importTree", f("handle", handle, "sourceRoot", source.toString()));
            assertError(r, "PATH_UNSAFE");
            for (Map<String, Object> e : r.events("entry")) {
                assertFalse(((String) e.get("path")).startsWith("b-junction"), "nothing behind the junction was copied");
            }
            // A junction as the source root itself is refused too.
            assertError(w.call("importTree", f("handle", handle, "sourceRoot", junction.toString())), "PATH_UNSAFE");
        }
        assertEquals("don't touch", Files.readString(precious));
        assertEquals(before, Files.getLastModifiedTime(precious));
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(outside)) {
            List<Path> entries = new ArrayList<>();
            ds.forEach(entries::add);
            assertEquals(List.of(precious), entries);
        }
        Files.delete(junction);
    }

    @Test
    void symlinkInSourceIsRefused() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Path target = tmp.resolve("target.txt");
        Files.writeString(target, "target");
        try {
            Files.createSymbolicLink(source.resolve("link.txt"), target);
        } catch (IOException | UnsupportedOperationException e) {
            assumeTrue(false, "this account can't create symbolic links");
        }
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);
            assertError(w.call("importTree", f("handle", handle, "sourceRoot", source.toString())), "PATH_UNSAFE");
        }
        assertEquals("target", Files.readString(target));
    }

    @Test
    void nonPortableAndCollidingNamesAreRefused() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        // Two names that differ only in Unicode form collide in the vault.
        Files.writeString(source.resolve("\u00e9.txt"), "nfc");
        Files.writeString(source.resolve("e\u0301.txt"), "nfd");
        // APFS treats both forms as 1 name, so the second write replaced the first and there's
        // no collision to refuse.
        try (var names = Files.list(source)) {
            assumeTrue(names.count() == 2, "this file system stores both Unicode forms as 1 name");
        }
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);
            assertError(w.call("importTree", f("handle", handle, "sourceRoot", source.toString())), "PATH_UNSAFE");
        }
    }

    // ------------------------------------------------------------------ rewrap

    @Test
    void rewrapStageCommitFinish() throws Exception {
        Path vault = tmp.resolve("vault");
        Path source = tmp.resolve("source");
        Files.createDirectories(source.resolve("sub"));
        Files.writeString(source.resolve("sub").resolve("a.txt"), "alpha");
        Files.write(source.resolve("b.bin"), randomBytes(200_000, 7));
        String op = UUID.randomUUID().toString();
        Path live = vault.resolve("masterkey.cryptomator");
        Path staged = vault.resolve("masterkey.cryptomator.lockwell-new-" + op);
        Path backup = vault.resolve("masterkey.cryptomator.lockwell-old-" + op);
        try (WorkerProcess w = start()) {
            String id = initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);
            assertTrue(w.call("importTree", f("handle", handle, "sourceRoot", source.toString())).ok());
            assertTrue(w.call("close", f("handle", handle)).ok());
            Map<String, byte[]> before = snapshot(vault.resolve("d"));
            byte[] liveBefore = Files.readAllBytes(live);

            assertError(w.call("rewrapStage", f("vaultDir", vault.toString(), "operationId", op,
                    "oldPassword", "wrong password", "newPassword", NEW_PASSWORD)), "AUTH_FAILED_OR_KEY_METADATA_INVALID");
            assertFalse(Files.exists(staged));
            assertError(w.call("rewrapStage", f("vaultDir", vault.toString(), "operationId", "NOT-A-UUID",
                    "oldPassword", PASSWORD, "newPassword", NEW_PASSWORD)), "PROTOCOL");

            WorkerProcess.Response stage = w.call("rewrapStage", f("vaultDir", vault.toString(), "operationId", op,
                    "oldPassword", PASSWORD, "newPassword", NEW_PASSWORD));
            assertTrue(stage.ok(), () -> stage.code() + " " + stage.message());
            assertTrue(Files.isRegularFile(staged));
            assertArrayEquals(liveBefore, Files.readAllBytes(live), "stage leaves the live key file alone");
            assertError(w.call("rewrapStage", f("vaultDir", vault.toString(), "operationId", op,
                    "oldPassword", PASSWORD, "newPassword", NEW_PASSWORD)), "DESTINATION_EXISTS");

            WorkerProcess.Response commit = w.call("rewrapCommit", f("vaultDir", vault.toString(), "operationId", op,
                    "newPassword", NEW_PASSWORD));
            assertTrue(commit.ok(), () -> commit.code() + " " + commit.message());
            assertFalse(Files.exists(staged));
            assertArrayEquals(liveBefore, Files.readAllBytes(backup), "backup holds the old key file");
            assertFalse(java.util.Arrays.equals(liveBefore, Files.readAllBytes(live)));
            // A retried commit is idempotent.
            assertTrue(w.call("rewrapCommit", f("vaultDir", vault.toString(), "operationId", op, "newPassword", NEW_PASSWORD)).ok());

            WorkerProcess.Response finish = w.call("rewrapFinish", f("vaultDir", vault.toString(), "operationId", op,
                    "newPassword", NEW_PASSWORD, "oldPassword", PASSWORD));
            assertTrue(finish.ok(), () -> finish.code() + " " + finish.message());
            assertEquals(true, finish.result().get("oldPasswordRejected"));
            assertFalse(Files.exists(backup));
            assertFalse(Files.exists(staged));

            assertError(w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD)),
                    "AUTH_FAILED_OR_KEY_METADATA_INVALID");
            WorkerProcess.Response reopened = w.call("authenticate", f("vaultDir", vault.toString(), "password", NEW_PASSWORD));
            assertTrue(reopened.ok());
            assertEquals(id, reopened.result().get("engineVaultId"));
            String h2 = (String) reopened.result().get("handle");
            WorkerProcess.Response list = w.call("listTree", f("handle", h2, "hashes", true));
            assertTrue(list.ok());
            assertEquals(2L, list.result().get("files"));
            assertTrue(w.call("close", f("handle", h2)).ok());
            Map<String, byte[]> after = snapshot(vault.resolve("d"));
            assertEquals(before.keySet(), after.keySet(), "same files under d/");
            for (Map.Entry<String, byte[]> e : before.entrySet()) {
                assertArrayEquals(e.getValue(), after.get(e.getKey()), "byte-identical: " + e.getKey());
            }
        }
    }

    @Test
    void rewrapAbortRemovesOnlyTheStagedFile() throws Exception {
        Path vault = tmp.resolve("vault");
        String op = UUID.randomUUID().toString();
        Path live = vault.resolve("masterkey.cryptomator");
        Path staged = vault.resolve("masterkey.cryptomator.lockwell-new-" + op);
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            byte[] liveBefore = Files.readAllBytes(live);
            assertTrue(w.call("rewrapStage", f("vaultDir", vault.toString(), "operationId", op,
                    "oldPassword", PASSWORD, "newPassword", NEW_PASSWORD)).ok());
            assertTrue(Files.exists(staged));
            assertTrue(w.call("rewrapAbort", f("vaultDir", vault.toString(), "operationId", op)).ok());
            assertFalse(Files.exists(staged));
            assertArrayEquals(liveBefore, Files.readAllBytes(live));
            String handle = authenticate(w, vault, PASSWORD);
            assertTrue(w.call("close", f("handle", handle)).ok());
            // Abort with nothing staged is a no-op.
            assertTrue(w.call("rewrapAbort", f("vaultDir", vault.toString(), "operationId", op)).ok());
            // Commit without a staged file needs recovery.
            assertError(w.call("rewrapCommit", f("vaultDir", vault.toString(), "operationId", op, "newPassword", NEW_PASSWORD)),
                    "RECOVERY_REQUIRED");
        }
    }

    /** Protocol section 4.3: a key file that is gone is put back from its spare copy, and the answer says so once. */
    @Test
    void aKeyFileThatIsGoneIsPutBack() throws Exception {
        Path vault = tmp.resolve("vault");
        Path live = vault.resolve("masterkey.cryptomator");
        try (WorkerProcess w = start()) {
            String id = initialize(w, vault, PASSWORD);
            byte[] before = Files.readAllBytes(live);
            Files.delete(live);
            assertError(w.call("authenticate", f("vaultDir", vault.toString(), "password", "not the password")),
                    "AUTH_FAILED_OR_KEY_METADATA_INVALID");
            for (boolean restored : new boolean[] {true, false}) {
                WorkerProcess.Response r = w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD));
                assertTrue(r.ok(), () -> r.code() + " " + r.message());
                assertEquals(id, r.result().get("engineVaultId"));
                assertEquals(restored ? true : null, r.result().get("keyFileRestored"));
                assertArrayEquals(before, Files.readAllBytes(live));
                assertTrue(w.call("close", f("handle", r.result().get("handle"))).ok());
            }
        }
    }

    /** Protocol sections 4.5 and 4.6: a damaged file is named in the error, or reported and left out with {@code skipDamaged}. */
    @Test
    void aDamagedFileIsNamedOrSkipped() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source.resolve("docs"));
        Files.writeString(source.resolve("docs").resolve("fine.txt"), "fine");
        Files.write(source.resolve("docs").resolve("broken.bin"), randomBytes(50_000, 3));
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);
            assertTrue(w.call("importTree", f("handle", handle, "sourceRoot", source.toString())).ok());
            assertTrue(w.call("close", f("handle", handle)).ok());
            try (var stored = Files.walk(vault.resolve("d"))) {
                Path largest = stored.filter(Files::isRegularFile)
                        .max(java.util.Comparator.comparingLong(p -> p.toFile().length())).orElseThrow();
                byte[] bytes = Files.readAllBytes(largest);
                bytes[bytes.length - 1] ^= 1;
                Files.write(largest, bytes);
            }
            String again = authenticate(w, vault, PASSWORD);
            WorkerProcess.Response listed = w.call("listTree", f("handle", again, "hashes", true));
            assertError(listed, "VERIFICATION_FAILED");
            assertEquals("docs/broken.bin", listed.path());
            WorkerProcess.Response exported = w.call("exportTree", f("handle", again, "destRoot", tmp.resolve("out").toString()));
            assertError(exported, "VERIFICATION_FAILED");
            assertEquals("docs/broken.bin", exported.path());

            Path dest = tmp.resolve("restored");
            for (WorkerProcess.Response r : List.of(w.call("listTree", f("handle", again, "hashes", true, "skipDamaged", true)),
                    w.call("exportTree", f("handle", again, "destRoot", dest.toString(), "skipDamaged", true)))) {
                assertTrue(r.ok(), () -> r.code() + " " + r.message());
                assertEquals(Map.of("files", 2L, "dirs", 1L, "bytes", 4L, "damagedEntries", 1L), r.result());
                Map<String, Object> broken = r.events("entry").stream().filter(e -> "docs/broken.bin".equals(e.get("path"))).findFirst().orElseThrow();
                assertEquals("file", broken.get("kind"));
                assertEquals(true, broken.get("damaged"));
                assertFalse(broken.containsKey("sha256"));
                assertTrue(r.events("entry").stream().filter(e -> e != broken).noneMatch(e -> e.containsKey("damaged")));
            }
            assertEquals("fine", Files.readString(dest.resolve("docs").resolve("fine.txt")));
            assertFalse(Files.exists(dest.resolve("docs").resolve("broken.bin")));
            // The size of a cut file can exist or not. This one only has a wrong byte.
            assertEquals(0L, w.call("auditVault", f("handle", again)).result().get("hiddenItems"));
        }
    }

    @Test
    void hostileKdfParametersAreRejectedFast() throws Exception {
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            Path keyFile = vault.resolve("masterkey.cryptomator");
            Map<String, Object> json = TestJson.object(Files.readString(keyFile));
            json.put("scryptCostParam", 1L << 30);
            Files.writeString(keyFile, TestJson.write(json));
            long start = System.nanoTime();
            assertError(w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD)), "UNSUPPORTED_FORMAT");
            long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
            assertTrue(millis < 3000, "rejected in " + millis + " ms");
            assertError(w.call("rewrapStage", f("vaultDir", vault.toString(), "operationId", UUID.randomUUID().toString(),
                    "oldPassword", PASSWORD, "newPassword", NEW_PASSWORD)), "UNSUPPORTED_FORMAT");
            json.put("scryptCostParam", 32768L);
            json.put("scryptBlockSize", 64L);
            Files.writeString(keyFile, TestJson.write(json));
            assertError(w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD)), "UNSUPPORTED_FORMAT");
        }
    }

    // ------------------------------------------------------------------ protocol behaviour

    @Test
    void oversizeLineGivesProtocolErrorAndExit2() throws Exception {
        try (WorkerProcess w = start()) {
            byte[] line = new byte[1024 * 1024 + 10];
            java.util.Arrays.fill(line, (byte) 'x');
            w.sendBytes(line);
            w.sendBytes(new byte[]{'\n'});
            Map<String, Object> response = w.nextLine(30);
            assertEquals(0L, response.get("id"));
            assertEquals(false, response.get("ok"));
            assertEquals("PROTOCOL", ((Map<?, ?>) response.get("error")).get("code"));
            assertEquals(2, w.waitForExit(30));
        }
    }

    @Test
    void lineOfExactlyOneMebibyteIsStillParsed() throws Exception {
        try (WorkerProcess w = start()) {
            String prefix = "{\"v\":1,\"id\":1,\"op\":\"hello\"}";
            String padded = prefix + " ".repeat(1024 * 1024 - prefix.length());
            assertEquals(1024 * 1024, padded.getBytes(StandardCharsets.UTF_8).length);
            w.sendRaw(padded);
            WorkerProcess.Response r = w.awaitResponse(1, 30);
            assertTrue(r.ok());
        }
    }

    @Test
    void unknownOpGivesProtocolAndTheWorkerCarriesOn() throws Exception {
        try (WorkerProcess w = start()) {
            WorkerProcess.Response r = w.call("formatDisk");
            assertError(r, "PROTOCOL");
            assertTrue(w.call("hello").ok());
            assertTrue(w.call("shutdown").ok());
            assertEquals(0, w.waitForExit(30));
        }
    }

    @Test
    void malformedJsonIsFatal() throws Exception {
        try (WorkerProcess w = start()) {
            w.sendRaw("{not json");
            Map<String, Object> response = w.nextLine(30);
            assertEquals(0L, response.get("id"));
            assertEquals("PROTOCOL", ((Map<?, ?>) response.get("error")).get("code"));
            assertEquals(2, w.waitForExit(30));
        }
    }

    @Test
    void duplicateRequestIdIsFatal() throws Exception {
        try (WorkerProcess w = start()) {
            w.sendRaw("{\"v\":1,\"id\":5,\"op\":\"hello\"}");
            assertTrue(w.awaitResponse(5, 30).ok());
            w.sendRaw("{\"v\":1,\"id\":5,\"op\":\"hello\"}");
            Map<String, Object> response = w.nextLine(30);
            assertEquals(0L, response.get("id"));
            assertEquals(2, w.waitForExit(30));
        }
    }

    @Test
    void cancelDuringLargeImportGivesCancelled() throws Exception {
        Path source = tmp.resolve("big-source");
        Files.createDirectories(source);
        byte[] block = randomBytes(256 * 1024, 3);
        for (int i = 0; i < 400; i++) {
            Files.write(source.resolve(String.format("file-%04d.bin", i)), block);
        }
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);
            long importId = w.nextId();
            w.send(importId, "importTree", f("handle", handle, "sourceRoot", source.toString()));
            // Wait for the first entry event so the import is surely running, then cancel it.
            Map<String, Object> first = w.nextLine(120);
            assertEquals(importId, first.get("id"));
            long cancelId = w.nextId();
            w.send(cancelId, "cancel", f("target", importId));
            boolean cancelAnswered = false;
            WorkerProcess.Response importResponse = null;
            int entries = 1;
            while (importResponse == null || !cancelAnswered) {
                Map<String, Object> line = w.nextLine(120);
                long id = ((Number) line.get("id")).longValue();
                if (id == cancelId) {
                    assertEquals(true, line.get("ok"));
                    cancelAnswered = true;
                } else if (line.containsKey("event")) {
                    if ("entry".equals(line.get("event"))) {
                        entries++;
                    }
                } else {
                    assertEquals(importId, id);
                    assertEquals(false, line.get("ok"), "import must not complete after cancel");
                    importResponse = new WorkerProcess.Response(id, false, null,
                            (String) ((Map<?, ?>) line.get("error")).get("code"), null, null, List.of());
                }
            }
            assertEquals("CANCELLED", importResponse.code());
            assertTrue(entries < 400, "import stopped early, entries=" + entries);
            // A cancel for a request that doesn't exist is answered with {} too.
            assertTrue(w.call("cancel", f("target", 9999)).ok());
            assertTrue(w.call("hello").ok());
        }
    }

    @Test
    void stdinEofExitsCleanly() throws Exception {
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            authenticate(w, vault, PASSWORD);
            w.closeStdin();
            assertEquals(0, w.waitForExit(60));
        }
    }

    @Test
    void shutdownClosesHandlesAndExits0() throws Exception {
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            authenticate(w, vault, PASSWORD);
            assertTrue(w.call("shutdown").ok());
            assertEquals(0, w.waitForExit(60));
        }
    }

    @Test
    void mountWithoutProviderGivesDependencyMissing() throws Exception {
        Path vault = tmp.resolve("vault");
        try (WorkerProcess w = start()) {
            @SuppressWarnings("unchecked")
            Map<String, Object> caps = (Map<String, Object>) w.call("hello").result().get("capabilities");
            assumeTrue(Boolean.FALSE.equals(caps.get("mount")), "a mount provider is installed here");
            initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);
            // A drive letter on Windows, an absolute folder on macOS and Linux. Either passes the
            // path check, so the missing provider is what's refused.
            String mountPoint = MountProviders.Os.current() == MountProviders.Os.WINDOWS
                    ? "V:\\"
                    : tmp.resolve("mnt").toAbsolutePath().toString();
            assertError(w.call("mount", f("handle", handle, "mountPoint", mountPoint, "readOnly", false, "volumeName", "Personal")),
                    "DEPENDENCY_MISSING");
            assertError(w.call("mount", f("handle", handle, "mountPoint", mountPoint, "volumeName", "a,allow_other")), "PROTOCOL");
            WorkerProcess.Response unmount = w.call("unmount", f("handle", handle));
            assertTrue(unmount.ok());
            assertEquals(Map.of("status", "clean", "mounted", false, "failedWrites", 0L), unmount.result());
        }
    }

    /**
     * Protocol sections 4.14 to 4.16 and the mount root of 4.11 through the shaded jar: a
     * protected file's layout (content/ plus encrypted .lockwell/item.json), the capability
     * flags, events and results, and the refusals. No mount is made here: every root is refused
     * before a provider is asked, and the mount point isn't a drive letter.
     */
    @Test
    void fileOpsMetadataAndMountRootOverTheProtocol() throws Exception {
        Path vault = tmp.resolve("vault");
        byte[] data = new byte[2 * 1024 * 1024 + 3];
        new Random(77).nextBytes(data);
        Path source = tmp.resolve("Passport scan.pdf");
        Files.write(source, data);
        Files.setLastModifiedTime(source, FILE_TIME);
        String doc = "{\"schemaVersion\":1,\"kind\":\"file\",\"primaryName\":\"Passport scan.pdf\",\"createdAtUnix\":1733300000}";
        try (WorkerProcess w = start()) {
            @SuppressWarnings("unchecked")
            Map<String, Object> caps = (Map<String, Object>) w.call("hello").result().get("capabilities");
            for (String cap : List.of("importFile", "exportFile", "metadata", "mountRoot")) {
                assertEquals(true, caps.get(cap), cap);
            }
            initialize(w, vault, PASSWORD);
            String handle = authenticate(w, vault, PASSWORD);

            WorkerProcess.Response imported = w.call("importFile",
                    f("handle", handle, "sourceFile", source.toString(), "destPath", "content/Passport scan.pdf"));
            assertTrue(imported.ok(), () -> imported.code() + " " + imported.message());
            assertEquals(Map.of("files", 1L, "dirs", 0L, "bytes", (long) data.length), imported.result());
            List<Map<String, Object>> entries = imported.events("entry");
            assertEquals(1, entries.size());
            assertEquals("content/Passport scan.pdf", entries.getFirst().get("path"));
            assertEquals(sha256(data), entries.getFirst().get("sha256"));
            assertEquals(FILE_TIME.toMillis(), entries.getFirst().get("mtimeMs"));
            assertError(w.call("importFile", f("handle", handle, "sourceFile", source.toString(), "destPath", "content/Passport scan.pdf")),
                    "DESTINATION_EXISTS");
            assertError(w.call("importFile", f("handle", handle, "sourceFile", source.toString(), "destPath", "../escape.pdf")),
                    "PATH_UNSAFE");

            WorkerProcess.Response missing = w.call("readMetadata", f("handle", handle, "path", ".lockwell/item.json"));
            assertTrue(missing.ok());
            assertTrue(missing.result().containsKey("json") && missing.result().get("json") == null);
            assertTrue(w.call("writeMetadata", f("handle", handle, "path", ".lockwell/item.json", "json", doc)).ok());
            assertEquals(doc, w.call("readMetadata", f("handle", handle, "path", ".lockwell/item.json")).result().get("json"));
            assertError(w.call("writeMetadata", f("handle", handle, "path", "content/item.json", "json", doc)), "PATH_UNSAFE");
            assertError(w.call("writeMetadata", f("handle", handle, "path", ".lockwell/item.json", "json", "[1]")), "PROTOCOL");

            // The listing shows the layout of a protected file.
            WorkerProcess.Response listed = w.call("listTree", f("handle", handle));
            List<String> paths = new ArrayList<>();
            listed.events("entry").forEach(e -> paths.add((String) e.get("path")));
            assertEquals(List.of(".lockwell", ".lockwell/item.json", "content", "content/Passport scan.pdf"), paths.stream().sorted().toList());

            Path dest = tmp.resolve("out").resolve("Passport scan.pdf");
            Files.createDirectory(dest.getParent());
            WorkerProcess.Response exported = w.call("exportFile",
                    f("handle", handle, "srcPath", "content/Passport scan.pdf", "destFile", dest.toString()));
            assertTrue(exported.ok(), () -> exported.code() + " " + exported.message());
            assertEquals(sha256(data), exported.events("entry").getFirst().get("sha256"));
            assertArrayEquals(data, Files.readAllBytes(dest));
            assertEquals(FILE_TIME.toMillis(), Files.getLastModifiedTime(dest).toMillis());
            assertError(w.call("exportFile", f("handle", handle, "srcPath", "content/Passport scan.pdf", "destFile", dest.toString())),
                    "DESTINATION_EXISTS");
            assertError(w.call("exportFile", f("handle", handle, "srcPath", "content/none.pdf", "destFile", tmp.resolve("n").toString())),
                    "PAYLOAD_MISSING");

            // Mount roots that are refused before any provider is asked.
            String mountPoint = tmp.resolve("mnt").toString();
            assertError(w.call("mount", f("handle", handle, "mountPoint", mountPoint, "root", "../content")), "PATH_UNSAFE");
            assertError(w.call("mount", f("handle", handle, "mountPoint", mountPoint, "root", "missing")), "PAYLOAD_MISSING");
            assertError(w.call("mount", f("handle", handle, "mountPoint", mountPoint, "root", ".lockwell/item.json")), "INVALID_SELECTION");
            assertError(w.call("mount", f("handle", handle, "mountPoint", mountPoint, "root", "")), "PATH_UNSAFE");
            assertError(w.call("importFile", f("handle", handle, "sourceFile", source.toString(), "destPath", "x", "root", "y")), "PROTOCOL");
            assertTrue(w.call("hello").ok(), "the worker carries on after a bad request");

            // The original name never reaches a log line.
            assertFalse(w.stderr().contains("Passport"));
            assertTrue(w.call("close", f("handle", handle)).ok());
        }
        // The vault folder holds no clear name or content.
        try (var all = Files.walk(vault)) {
            for (Path p : all.filter(Files::isRegularFile).toList()) {
                assertFalse(vault.relativize(p).toString().contains("Passport"), "a clear name on disk");
                assertFalse(new String(Files.readAllBytes(p), StandardCharsets.ISO_8859_1).contains("Passport"), "clear content on disk");
            }
        }
    }

    @Test
    void passwordsNeverReachStdoutOrStderr() throws Exception {
        Path vault = tmp.resolve("vault");
        String op = UUID.randomUUID().toString();
        try (WorkerProcess w = start()) {
            initialize(w, vault, PASSWORD);
            w.call("authenticate", f("vaultDir", vault.toString(), "password", "Wrong-" + PASSWORD));
            w.call("rewrapStage", f("vaultDir", vault.toString(), "operationId", op, "oldPassword", PASSWORD, "newPassword", NEW_PASSWORD));
            w.call("rewrapCommit", f("vaultDir", vault.toString(), "operationId", op, "newPassword", NEW_PASSWORD));
            w.call("rewrapFinish", f("vaultDir", vault.toString(), "operationId", op, "newPassword", NEW_PASSWORD, "oldPassword", PASSWORD));
            w.call("authenticate", f("vaultDir", vault.toString(), "password", 12345));
            assertTrue(w.call("shutdown").ok());
            assertEquals(0, w.waitForExit(60));
            String all = w.stdoutCopy() + w.stderr();
            for (String secret : List.of(PASSWORD, NEW_PASSWORD, "Zebra-Quokka", "Lantern-Orchid")) {
                assertFalse(all.contains(secret), "secret leaked");
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    private static void buildSourceTree(Path root, Map<String, byte[]> files, List<String> dirs) throws IOException {
        Files.createDirectories(root);
        addFile(root, "empty.txt", new byte[0], files);
        addDir(root, "empty-dir", dirs);
        addDir(root, "a", dirs);
        addDir(root, "a/b", dirs);
        addDir(root, "a/b/c", dirs);
        addFile(root, "a/b/c/deep.txt", "deep".getBytes(StandardCharsets.UTF_8), files);
        addFile(root, "a/sibling.txt", "sibling".getBytes(StandardCharsets.UTF_8), files);
        addFile(root, "big.bin", randomBytes(5 * 1024 * 1024, 42), files);
        addFile(root, "name with spaces.txt", "spaces".getBytes(StandardCharsets.UTF_8), files);
        addFile(root, "it's 'single' quoted.txt", "quotes".getBytes(StandardCharsets.UTF_8), files);
        addFile(root, "\u201ccurly\u201d and \u00abangle\u00bb.txt", "curly".getBytes(StandardCharsets.UTF_8), files);
        // NFD names in the source, expected back in NFC.
        String nfdFile = Normalizer.normalize("Caf\u00e9 r\u00e9sum\u00e9.txt", Normalizer.Form.NFD);
        Files.write(root.resolve(nfdFile), "nfd".getBytes(StandardCharsets.UTF_8));
        files.put("Caf\u00e9 r\u00e9sum\u00e9.txt", "nfd".getBytes(StandardCharsets.UTF_8));
        String nfdDir = Normalizer.normalize("\u00e9t\u00e9", Normalizer.Form.NFD);
        Files.createDirectory(root.resolve(nfdDir));
        dirs.add("\u00e9t\u00e9");
        Files.write(root.resolve(nfdDir).resolve("inner.txt"), "inner".getBytes(StandardCharsets.UTF_8));
        files.put("\u00e9t\u00e9/inner.txt", "inner".getBytes(StandardCharsets.UTF_8));
        // Fixed times so the round trip can be checked. Files first, then directories bottom up.
        for (String rel : files.keySet()) {
            Files.setLastModifiedTime(resolveSource(root, rel), FILE_TIME);
        }
        List<String> bottomUp = new ArrayList<>(dirs);
        bottomUp.sort((x, y) -> Integer.compare(y.length(), x.length()));
        for (String rel : bottomUp) {
            Files.setLastModifiedTime(resolveSource(root, rel), DIR_TIME);
        }
    }

    private static Path resolveSource(Path root, String nfcRel) {
        Path direct = root.resolve(nfcRel);
        if (Files.exists(direct, LinkOption.NOFOLLOW_LINKS)) {
            return direct;
        }
        return root.resolve(Normalizer.normalize(nfcRel, Normalizer.Form.NFD));
    }

    private static void addFile(Path root, String rel, byte[] content, Map<String, byte[]> files) throws IOException {
        Files.write(root.resolve(rel), content);
        files.put(rel, content);
    }

    private static void addDir(Path root, String rel, List<String> dirs) throws IOException {
        Files.createDirectory(root.resolve(rel));
        dirs.add(rel);
    }

    private static byte[] randomBytes(int n, long seed) {
        byte[] b = new byte[n];
        new Random(seed).nextBytes(b);
        return b;
    }

    private static String sha256(byte[] data) throws Exception {
        return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private static void assertEntriesMatch(List<Map<String, Object>> entries, Map<String, byte[]> files,
                                           List<String> dirs, boolean withHashes) throws Exception {
        Map<String, String> seenFiles = new TreeMap<>();
        List<String> seenDirs = new ArrayList<>();
        for (Map<String, Object> e : entries) {
            String path = (String) e.get("path");
            assertEquals(Normalizer.normalize(path, Normalizer.Form.NFC), path, "entry paths are NFC");
            assertFalse(path.startsWith("/") || path.endsWith("/") || path.contains("\\"), path);
            if ("dir".equals(e.get("kind"))) {
                seenDirs.add(path);
                assertFalse(e.containsKey("sha256"));
            } else {
                assertEquals("file", e.get("kind"));
                assertEquals((long) files.get(path).length, e.get("size"), path);
                if (withHashes) {
                    String hash = (String) e.get("sha256");
                    assertEquals(sha256(files.get(path)), hash, path);
                    seenFiles.put(path, hash);
                } else {
                    assertFalse(e.containsKey("sha256"));
                    seenFiles.put(path, "");
                }
            }
        }
        assertEquals(files.keySet(), seenFiles.keySet());
        assertEquals(new java.util.TreeSet<>(dirs), new java.util.TreeSet<>(seenDirs));
        assertNotEquals(0, entries.size());
    }

    private static void readTree(Path dir, String prefix, Map<String, byte[]> files, List<String> dirs) throws IOException {
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            for (Path p : ds) {
                String name = Normalizer.normalize(p.getFileName().toString(), Normalizer.Form.NFC);
                String rel = prefix.isEmpty() ? name : prefix + "/" + name;
                BasicFileAttributes a = Files.readAttributes(p, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (a.isDirectory()) {
                    dirs.add(rel);
                    readTree(p, rel, files, dirs);
                } else {
                    files.put(rel, Files.readAllBytes(p));
                }
            }
        }
    }

    private static Map<String, byte[]> snapshot(Path root) throws IOException {
        Map<String, byte[]> result = new TreeMap<>();
        try (var stream = Files.walk(root)) {
            for (Path p : stream.toList()) {
                if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    result.put(root.relativize(p).toString(), Files.readAllBytes(p));
                }
            }
        }
        return result;
    }
}
