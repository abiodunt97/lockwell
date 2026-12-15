package dev.lockwell.worker;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Real mounts through the shaded jar (protocol section 4.11, plan section 6.4). Runs where a
 * local mount provider is installed and skips elsewhere. {@code LOCKWELL_EXPECT_MOUNT=1}
 * turns a missing provider into a failure.
 *
 * <p>Only a fresh synthetic vault in a temporary folder is mounted, at a drive letter that no
 * drive, DOS device or remembered network mapping uses (Windows, same order as
 * {@code lockwell_platform}) or at an empty private folder (Linux, macOS). Every path that
 * leaves a mount behind unmounts it in a {@code finally} block and checks that it's gone.
 */
class MountIT {

    private static final String PASSWORD = "Mount-Test 7731 synthetic";
    private static final String LETTERS = "VWXYZUTSRQPONMLKJIHGFED";
    private static final HexFormat HEX = HexFormat.of();
    /** How long the worker waits for open files to close before it answers (protocol section 4.11). */
    private static final long WAIT_MILLIS = 3_000;

    @TempDir
    Path tmp;

    private static Map<String, Object> f(Object... kv) {
        Map<String, Object> map = new java.util.LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            map.put((String) kv[i], kv[i + 1]);
        }
        return map;
    }

    private static boolean windows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    @Test
    void unmountRefusesWhileAFileIsOpenAndSucceedsOnceItIsClosed() throws Exception {
        String smbDir = System.getenv("LOCKWELL_SMB_DIR");
        if (smbDir == null) {
            exerciseReadWriteMount(tmp.resolve("vault"));
            return;
        }
        Path fixture = Files.createTempDirectory(Path.of(smbDir), "lockwell-mount-it-");
        try {
            exerciseReadWriteMount(fixture.resolve("vault"));
        } finally {
            try (var tree = Files.walk(fixture)) {
                for (Path entry : tree.sorted(java.util.Comparator.reverseOrder()).toList()) {
                    Files.delete(entry);
                }
            }
        }
    }

    private void exerciseReadWriteMount(Path vault) throws Exception {
        Random random = new Random(4242);
        byte[] first = bytes(random, 5000);
        byte[] second = bytes(random, 300 * 1024);
        Path source = tmp.resolve("source");
        Files.createDirectories(source.resolve("dir"));
        Files.write(source.resolve("first.txt"), first);
        Files.write(source.resolve("dir").resolve("second.bin"), second);
        Files.createDirectories(tmp.resolve("jvm-errors"));

        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            @SuppressWarnings("unchecked")
            Map<String, Object> caps = (Map<String, Object>) w.call("hello").result().get("capabilities");
            if ("1".equals(System.getenv("LOCKWELL_EXPECT_MOUNT"))) {
                assertEquals(true, caps.get("mount"), "LOCKWELL_EXPECT_MOUNT=1 but no mount provider was found");
            } else {
                assumeTrue(Boolean.TRUE.equals(caps.get("mount")), "no local mount provider is installed here");
            }
            assertTrue(w.call("initialize", f("vaultDir", vault.toString(), "password", PASSWORD)).ok());
            WorkerProcess.Response auth = w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD));
            assertTrue(auth.ok());
            String handle = (String) auth.result().get("handle");
            WorkerProcess.Response imported = w.call("importTree", f("handle", handle, "sourceRoot", source.toString()));
            assertTrue(imported.ok(), () -> imported.code() + " " + imported.message());

            Path mountPoint = freeMountPoint();
            WorkerProcess.Response mount = w.call("mount",
                    f("handle", handle, "mountPoint", mountPoint.toString(), "readOnly", false, "volumeName", "Lockwell IT"));
            assertTrue(mount.ok(), () -> "mount failed: " + mount.code() + " " + mount.message() + "\n" + w.stderr());
            boolean mounted = true;
            List<Closeable> open = new ArrayList<>();
            byte[] changed = bytes(random, 7000);
            byte[] added = bytes(random, 40 * 1024);
            byte[] pending = bytes(random, 20 * 1024);
            try {
                assertEquals(mountPoint.toString(), mount.result().get("mountPoint"));
                assertTrue(Files.isDirectory(mountPoint));

                // Reads and writes through the mount.
                assertArrayEquals(first, Files.readAllBytes(mountPoint.resolve("first.txt")));
                assertArrayEquals(second, Files.readAllBytes(mountPoint.resolve("dir").resolve("second.bin")));
                Files.write(mountPoint.resolve("first.txt"), changed);
                Files.write(mountPoint.resolve("added.bin"), added);
                Files.createDirectory(mountPoint.resolve("made here"));
                assertArrayEquals(changed, Files.readAllBytes(mountPoint.resolve("first.txt")));

                // A program holds a file open with a write still in its own buffer. The
                // worker waits for it, then refuses: nothing has reached the vault yet.
                OutputStream editor = new BufferedOutputStream(Files.newOutputStream(mountPoint.resolve("pending.txt")), 64 * 1024);
                open.add(editor);
                editor.write(pending);
                long started = System.nanoTime();
                assertEquals("openHandles", unmountStatus(w, handle));
                long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
                assertTrue(waited >= WAIT_MILLIS - 200, "the worker waits for open files first, waited " + waited + " ms");
                assertTrue(Files.isDirectory(mountPoint), "a refused unmount leaves the mount in place");
                assertArrayEquals(added, Files.readAllBytes(mountPoint.resolve("added.bin")));
                assertEquals("ITEM_BUSY", w.call("close", f("handle", handle)).code());

                // The program saves and closes. A file open only for reading blocks as well.
                editor.close();
                open.remove(editor);
                FileChannel reader = FileChannel.open(mountPoint.resolve("added.bin"), StandardOpenOption.READ);
                open.add(reader);
                assertEquals(added.length, reader.read(ByteBuffer.allocate(added.length + 1), 0));
                assertEquals("openHandles", unmountStatus(w, handle));
                reader.close();
                open.remove(reader);

                // A handle that closes during the wait, like a preview or a virus scan, doesn't
                // block the unmount.
                FileChannel brief = FileChannel.open(mountPoint.resolve("first.txt"), StandardOpenOption.READ);
                open.add(brief);
                Thread closer = new Thread(() -> {
                    try {
                        Thread.sleep(WAIT_MILLIS / 3);
                        brief.close();
                    } catch (IOException | InterruptedException ignored) {
                        // The finally block below closes it.
                    }
                }, "brief-handle");
                closer.start();
                WorkerProcess.Response unmount = w.call("unmount", f("handle", handle));
                mounted = !Boolean.FALSE.equals(unmount.result().get("mounted"));
                assertTrue(unmount.ok(), () -> unmount.code() + " " + unmount.message());
                assertEquals("clean", unmount.result().get("status"), w::stderr);
                closer.join();
                mounted = false;
                assertGone(mountPoint);
            } finally {
                for (Closeable c : open) {
                    try {
                        c.close();
                    } catch (IOException ignored) {
                        // The mount may already be gone.
                    }
                }
                if (mounted) {
                    unmountForCleanup(w, handle);
                    assertGone(mountPoint);
                }
            }

            // Every change reached the vault, the buffered write included.
            WorkerProcess.Response listed = w.call("listTree", f("handle", handle, "hashes", true));
            assertTrue(listed.ok());
            Map<String, String> files = new TreeMap<>();
            Set<String> dirs = new HashSet<>();
            for (Map<String, Object> e : listed.events("entry")) {
                if ("dir".equals(e.get("kind"))) {
                    dirs.add((String) e.get("path"));
                } else {
                    files.put((String) e.get("path"), (String) e.get("sha256"));
                }
            }
            Map<String, String> expected = new TreeMap<>();
            expected.put("first.txt", sha256(changed));
            expected.put("dir/second.bin", sha256(second));
            expected.put("added.bin", sha256(added));
            expected.put("pending.txt", sha256(pending));
            assertEquals(expected, files);
            assertEquals(Set.of("dir", "made here"), dirs);
            assertTrue(w.call("close", f("handle", handle)).ok());
            assertTrue(w.call("shutdown").ok());
            assertEquals(0, w.waitForExit(60));
        }
    }

    /**
     * A protected file's vault mounted with {@code root: "content"} (protocol section 4.11): the
     * mount shows only the content folder, {@code .lockwell/} can't be seen or reached, an
     * editor's atomic save and its sidecar file work, open files still block the unmount, and the
     * encrypted metadata is unchanged afterwards.
     */
    @Test
    void aSubfolderRootShowsOnlyThatFolder() throws Exception {
        Random random = new Random(5151);
        byte[] original = bytes(random, 70 * 1024);
        byte[] saved = bytes(random, 50 * 1024);
        Path source = tmp.resolve("Passport.pdf");
        Files.write(source, original);
        Path vault = tmp.resolve("vault");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        String doc = "{\"schemaVersion\":1,\"kind\":\"file\",\"primaryName\":\"Passport.pdf\",\"createdAtUnix\":1733300000}";

        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            @SuppressWarnings("unchecked")
            Map<String, Object> caps = (Map<String, Object>) w.call("hello").result().get("capabilities");
            if ("1".equals(System.getenv("LOCKWELL_EXPECT_MOUNT"))) {
                assertEquals(true, caps.get("mount"), "LOCKWELL_EXPECT_MOUNT=1 but no mount provider was found");
            } else {
                assumeTrue(Boolean.TRUE.equals(caps.get("mount")), "no local mount provider is installed here");
            }
            assertEquals(true, caps.get("mountRoot"));
            assertTrue(w.call("initialize", f("vaultDir", vault.toString(), "password", PASSWORD)).ok());
            WorkerProcess.Response auth = w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD));
            String handle = (String) auth.result().get("handle");
            assertTrue(w.call("importFile", f("handle", handle, "sourceFile", source.toString(), "destPath", "content/Passport.pdf")).ok());
            assertTrue(w.call("writeMetadata", f("handle", handle, "path", ".lockwell/item.json", "json", doc)).ok());

            Path mountPoint = freeMountPoint();
            WorkerProcess.Response mount = w.call("mount",
                    f("handle", handle, "mountPoint", mountPoint.toString(), "volumeName", "Lockwell IT", "root", "content"));
            assertTrue(mount.ok(), () -> "mount failed: " + mount.code() + " " + mount.message() + "\n" + w.stderr());
            boolean mounted = true;
            List<Closeable> open = new ArrayList<>();
            try {
                assertEquals(List.of("Passport.pdf"), names(mountPoint), "only the content folder is mounted");
                assertFalse(Files.exists(mountPoint.resolve(".lockwell")));
                assertFalse(Files.exists(mountPoint.resolve(".lockwell").resolve("item.json")));
                assertFalse(Files.exists(mountPoint.resolve("..").resolve(".lockwell")));
                assertArrayEquals(original, Files.readAllBytes(mountPoint.resolve("Passport.pdf")));
                assertEquals("ITEM_BUSY", w.call("mount",
                        f("handle", handle, "mountPoint", mountPoint.toString(), "root", "content")).code());
                assertEquals("ITEM_BUSY", w.call("writeMetadata",
                        f("handle", handle, "path", ".lockwell/item.json", "json", "{}")).code());

                // An editor saves: a lock file next to the document, a temporary file, then a
                // rename over the original. ATOMIC_MOVE calls MoveFileEx directly, as editors do.
                // Without it Java's Windows move compares file indexes first, and fuse-nio-adapter
                // 7.1.0 reports none, so every file on the mount looks like the same file and the
                // move silently does nothing (docs/engine-worker-protocol.md section 4.11).
                Files.write(mountPoint.resolve("~$Passport.pdf"), new byte[]{1, 2, 3});
                Files.write(mountPoint.resolve("Passport.pdf.tmp"), saved);
                Files.move(mountPoint.resolve("Passport.pdf.tmp"), mountPoint.resolve("Passport.pdf"),
                        java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                assertEquals(List.of("Passport.pdf", "~$Passport.pdf"), names(mountPoint));
                assertArrayEquals(saved, Files.readAllBytes(mountPoint.resolve("Passport.pdf")));

                // The document is open in the program: the unmount waits, then refuses.
                FileChannel reader = FileChannel.open(mountPoint.resolve("Passport.pdf"), StandardOpenOption.READ);
                open.add(reader);
                assertEquals("openHandles", unmountStatus(w, handle));
                assertTrue(Files.isDirectory(mountPoint), "a refused unmount leaves the mount in place");
                reader.close();
                open.remove(reader);
                assertEquals("clean", unmountStatus(w, handle));
                mounted = false;
                assertGone(mountPoint);
            } finally {
                for (Closeable c : open) {
                    try {
                        c.close();
                    } catch (IOException ignored) {
                        // The mount may already be gone.
                    }
                }
                if (mounted) {
                    unmountForCleanup(w, handle);
                    assertGone(mountPoint);
                }
            }

            WorkerProcess.Response listed = w.call("listTree", f("handle", handle, "hashes", true));
            Map<String, String> files = new TreeMap<>();
            for (Map<String, Object> e : listed.events("entry")) {
                if ("file".equals(e.get("kind"))) {
                    files.put((String) e.get("path"), (String) e.get("sha256"));
                }
            }
            Map<String, String> expected = new TreeMap<>();
            expected.put(".lockwell/item.json", sha256(doc.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
            expected.put("content/Passport.pdf", sha256(saved));
            expected.put("content/~$Passport.pdf", sha256(new byte[]{1, 2, 3}));
            assertEquals(expected, files, "the save and the sidecar reached the vault, the metadata is unchanged");
            assertEquals(doc, w.call("readMetadata", f("handle", handle, "path", ".lockwell/item.json")).result().get("json"));
            assertTrue(w.call("close", f("handle", handle)).ok());
            assertTrue(w.call("shutdown").ok());
            assertEquals(0, w.waitForExit(60));
        }
    }

    /**
     * A save that can't reach storage (protocol section 4.11): the worker runs with a file size
     * limit of a few MiB, so cryptofs can't write the ciphertext of a larger file and keeps the
     * error until the file is forced. The mount's activity and every later unmount report the
     * failed write, and the unmount is still clean, because the vault itself is consistent. On
     * Linux the program gets the error from {@code close}. macFUSE's FSKit backend calls the
     * flush but drops its error (measured with macFUSE 5.5 on macOS 26), so there only the lock
     * can tell. Windows has no FUSE flush that could report it.
     */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void aSaveThatCantReachStorageIsCounted() throws Exception {
        Path vault = tmp.resolve("vault");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        List<String> limited = List.of("/bin/sh", "-c", "ulimit -f 4096 && exec \"$0\" \"$@\"");
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"), limited)) {
            @SuppressWarnings("unchecked")
            Map<String, Object> caps = (Map<String, Object>) w.call("hello").result().get("capabilities");
            assertEquals(true, caps.get("failedWrites"));
            if ("1".equals(System.getenv("LOCKWELL_EXPECT_MOUNT"))) {
                assertEquals(true, caps.get("mount"), "LOCKWELL_EXPECT_MOUNT=1 but no mount provider was found");
            } else {
                assumeTrue(Boolean.TRUE.equals(caps.get("mount")), "no local mount provider is installed here");
            }
            assertTrue(w.call("initialize", f("vaultDir", vault.toString(), "password", PASSWORD)).ok());
            WorkerProcess.Response auth = w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD));
            assertTrue(auth.ok());
            String handle = (String) auth.result().get("handle");
            Path mountPoint = freeMountPoint();
            WorkerProcess.Response mount = w.call("mount",
                    f("handle", handle, "mountPoint", mountPoint.toString(), "readOnly", false, "volumeName", "Lockwell IT"));
            assertTrue(mount.ok(), () -> "mount failed: " + mount.code() + " " + mount.message() + "\n" + w.stderr());
            boolean mounted = true;
            try {
                Files.write(mountPoint.resolve("fits.txt"), bytes(new Random(1), 1000));
                assertEquals(0L, ((Number) w.call("mountActivity", f("handle", handle)).result().get("failedWrites")).longValue());
                IOException failure = null;
                byte[] chunk = bytes(new Random(2), 256 * 1024);
                OutputStream out = Files.newOutputStream(mountPoint.resolve("too big.bin"));
                try {
                    for (int i = 0; i < 48; i++) {
                        out.write(chunk);
                    }
                } catch (IOException e) {
                    failure = e;
                } finally {
                    try {
                        out.close();
                    } catch (IOException e) {
                        failure = failure == null ? e : failure;
                    }
                }
                if (MountProviders.Os.current() == MountProviders.Os.LINUX) {
                    assertTrue(failure != null, "the program must hear that its save failed");
                }
                WorkerProcess.Response activity = w.call("mountActivity", f("handle", handle));
                assertTrue(activity.ok());
                assertEquals(1L, ((Number) activity.result().get("failedWrites")).longValue(), activity.result().toString());

                WorkerProcess.Response first = w.call("unmount", f("handle", handle));
                assertTrue(first.ok(), () -> first.code() + " " + first.message());
                assertEquals(Map.of("status", "clean", "mounted", false, "failedWrites", 1L), first.result());
                mounted = false;
                assertGone(mountPoint);
                WorkerProcess.Response again = w.call("unmount", f("handle", handle));
                assertEquals(first.result(), again.result(), "the count stays with the handle");
            } finally {
                if (mounted) {
                    unmountForCleanup(w, handle);
                    assertGone(mountPoint);
                }
            }
            // The vault is consistent: what fitted is there.
            WorkerProcess.Response listed = w.call("listTree", f("handle", handle));
            assertTrue(listed.ok());
            assertTrue(w.call("close", f("handle", handle)).ok());
            assertTrue(w.call("shutdown").ok());
            assertEquals(0, w.waitForExit(60));
        }
    }

    /**
     * Protocol section 4.19: after {@code setReadOnly} a real mount refuses new files and further
     * writes through a file that was open before, the refused changes count as failed writes, and
     * the vault keeps what was saved before the switch.
     */
    @Test
    void aMountSwitchedToReadOnlyRefusesChangesAndCountsThem() throws Exception {
        Path vault = tmp.resolve("vault");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            @SuppressWarnings("unchecked")
            Map<String, Object> caps = (Map<String, Object>) w.call("hello").result().get("capabilities");
            assertEquals(true, caps.get("readOnlySwitch"));
            if ("1".equals(System.getenv("LOCKWELL_EXPECT_MOUNT"))) {
                assertEquals(true, caps.get("mount"), "LOCKWELL_EXPECT_MOUNT=1 but no mount provider was found");
            } else {
                assumeTrue(Boolean.TRUE.equals(caps.get("mount")), "no local mount provider is installed here");
            }
            assertTrue(w.call("initialize", f("vaultDir", vault.toString(), "password", PASSWORD)).ok());
            WorkerProcess.Response auth = w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD));
            assertTrue(auth.ok());
            String handle = (String) auth.result().get("handle");
            WorkerProcess.Response early = w.call("setReadOnly", f("handle", handle));
            assertEquals("INVALID_SELECTION", early.code(), "nothing is mounted yet");
            Path mountPoint = freeMountPoint();
            WorkerProcess.Response mount = w.call("mount",
                    f("handle", handle, "mountPoint", mountPoint.toString(), "readOnly", false, "volumeName", "Lockwell IT"));
            assertTrue(mount.ok(), () -> "mount failed: " + mount.code() + " " + mount.message() + "\n" + w.stderr());
            boolean mounted = true;
            byte[] before = "saved before the switch".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            try {
                Files.write(mountPoint.resolve("kept.txt"), before);
                Files.write(mountPoint.resolve("read.txt"), before);
                FileChannel open = FileChannel.open(mountPoint.resolve("kept.txt"), StandardOpenOption.WRITE);
                WorkerProcess.Response switched = w.call("setReadOnly", f("handle", handle));
                assertTrue(switched.ok(), () -> switched.code() + " " + switched.message());
                try {
                    open.write(ByteBuffer.wrap(bytes(new Random(3), 64 * 1024)), 0);
                    open.force(true);
                } catch (IOException expected) {
                    // Refused at once, or at the flush when the kernel cached the write.
                } finally {
                    try {
                        open.close();
                    } catch (IOException expected) {
                        // macOS and Windows may report it here, or not at all.
                    }
                }
                boolean refused = false;
                try {
                    Files.write(mountPoint.resolve("new.txt"), before);
                } catch (IOException expected) {
                    refused = true;
                }
                assertTrue(refused, "a new file must be refused");
                // Not kept.txt: the kernel may still show its own copy of the refused write.
                assertArrayEquals(before, Files.readAllBytes(mountPoint.resolve("read.txt")), "reading still works");
                WorkerProcess.Response activity = w.call("mountActivity", f("handle", handle));
                assertTrue(((Number) activity.result().get("failedWrites")).longValue() >= 1, activity.result().toString());
                WorkerProcess.Response unmount = w.call("unmount", f("handle", handle));
                assertTrue(unmount.ok(), () -> unmount.code() + " " + unmount.message());
                assertEquals(false, unmount.result().get("mounted"), unmount.result().toString());
                mounted = false;
                assertGone(mountPoint);
            } finally {
                if (mounted) {
                    unmountForCleanup(w, handle);
                    assertGone(mountPoint);
                }
            }
            // The vault holds what was saved before the switch, and nothing after it.
            WorkerProcess.Response listed = w.call("listTree", f("handle", handle, "hashes", true));
            assertTrue(listed.ok());
            Map<String, Object> kept = listed.events("entry").stream()
                    .filter(e -> "kept.txt".equals(e.get("path"))).findFirst().orElseThrow();
            assertEquals(sha256(before), kept.get("sha256"));
            assertTrue(listed.events("entry").stream().noneMatch(e -> "new.txt".equals(e.get("path"))));
            assertTrue(w.call("close", f("handle", handle)).ok());
            assertTrue(w.call("shutdown").ok());
            assertEquals(0, w.waitForExit(60));
        }
    }

    /**
     * Linux: {@code renameat2} with {@code RENAME_EXCHANGE} gets EINVAL and changes nothing. fuse-nio-adapter
     * alone would replace the target, so {@code mv --exchange a b} destroyed {@code b}.
     */
    @Test
    @EnabledOnOs(OS.LINUX)
    void renameFlagsAreRefusedOnLinux() throws Throwable {
        Path vault = tmp.resolve("vault");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            @SuppressWarnings("unchecked")
            Map<String, Object> caps = (Map<String, Object>) w.call("hello").result().get("capabilities");
            if ("1".equals(System.getenv("LOCKWELL_EXPECT_MOUNT"))) {
                assertEquals(true, caps.get("mount"), "LOCKWELL_EXPECT_MOUNT=1 but no mount provider was found");
            } else {
                assumeTrue(Boolean.TRUE.equals(caps.get("mount")), "no local mount provider is installed here");
            }
            assertTrue(w.call("initialize", f("vaultDir", vault.toString(), "password", PASSWORD)).ok());
            String handle = (String) w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD)).result().get("handle");
            Path mountPoint = freeMountPoint();
            WorkerProcess.Response mount = w.call("mount", f("handle", handle, "mountPoint", mountPoint.toString()));
            assertTrue(mount.ok(), () -> "mount failed: " + mount.code() + " " + mount.message() + "\n" + w.stderr());
            try {
                Path a = mountPoint.resolve("a.txt");
                Path b = mountPoint.resolve("b.txt");
                Files.writeString(a, "synthetic a");
                Files.writeString(b, "synthetic b");
                int renameExchange = 2;
                assertEquals(22, renameat2(a, b, renameExchange), "EINVAL");
                assertEquals("synthetic a", Files.readString(a));
                assertEquals("synthetic b", Files.readString(b));
                assertEquals(0, renameat2(a, b, 0), "a plain rename still works");
                assertEquals("synthetic a", Files.readString(b));
            } finally {
                unmountForCleanup(w, handle);
                assertGone(mountPoint);
            }
            assertTrue(w.call("shutdown").ok());
        }
    }

    /**
     * Linux: a read-only mount is mounted {@code ro}, so the kernel refuses a change with EROFS
     * before it reaches the worker. The view alone would answer EACCES.
     */
    @Test
    @EnabledOnOs(OS.LINUX)
    void aReadOnlyLinuxMountIsReadOnlyInTheKernel() throws Exception {
        Path vault = tmp.resolve("vault");
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.writeString(source.resolve("kept.txt"), "synthetic");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            @SuppressWarnings("unchecked")
            Map<String, Object> caps = (Map<String, Object>) w.call("hello").result().get("capabilities");
            if ("1".equals(System.getenv("LOCKWELL_EXPECT_MOUNT"))) {
                assertEquals(true, caps.get("mount"), "LOCKWELL_EXPECT_MOUNT=1 but no mount provider was found");
            } else {
                assumeTrue(Boolean.TRUE.equals(caps.get("mount")), "no local mount provider is installed here");
            }
            assertTrue(w.call("initialize", f("vaultDir", vault.toString(), "password", PASSWORD)).ok());
            String handle = (String) w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD)).result().get("handle");
            assertTrue(w.call("importTree", f("handle", handle, "sourceRoot", source.toString())).ok());
            Path mountPoint = freeMountPoint();
            WorkerProcess.Response mount = w.call("mount", f("handle", handle, "mountPoint", mountPoint.toString(), "readOnly", true));
            assertTrue(mount.ok(), () -> "mount failed: " + mount.code() + " " + mount.message() + "\n" + w.stderr());
            try {
                assertEquals("synthetic", Files.readString(mountPoint.resolve("kept.txt")));
                java.nio.file.FileSystemException refused = org.junit.jupiter.api.Assertions.assertThrows(
                        java.nio.file.FileSystemException.class, () -> Files.writeString(mountPoint.resolve("new.txt"), "x"));
                assertTrue(String.valueOf(refused.getReason()).contains("Read-only file system"), refused.toString());
                String options = Files.readAllLines(Path.of("/proc/self/mountinfo")).stream()
                        .filter(line -> line.contains(" " + mountPoint + " "))
                        .findFirst().orElseThrow();
                assertTrue(options.contains(" ro,") || options.contains(" ro "), options);
            } finally {
                unmountForCleanup(w, handle);
                assertGone(mountPoint);
            }
            assertTrue(w.call("shutdown").ok());
        }
    }

    /** A worker with a vault made from {@code source}, mounted read-write. */
    private record Mounted(WorkerProcess worker, String handle, Path mountPoint, Path vault) {
    }

    private Mounted mountImported(WorkerProcess w, Path source) throws Exception {
        @SuppressWarnings("unchecked")
        Map<String, Object> caps = (Map<String, Object>) w.call("hello").result().get("capabilities");
        if ("1".equals(System.getenv("LOCKWELL_EXPECT_MOUNT"))) {
            assertEquals(true, caps.get("mount"), "LOCKWELL_EXPECT_MOUNT=1 but no mount provider was found");
        } else {
            assumeTrue(Boolean.TRUE.equals(caps.get("mount")), "no local mount provider is installed here");
        }
        Path vault = tmp.resolve("vault");
        assertTrue(w.call("initialize", f("vaultDir", vault.toString(), "password", PASSWORD)).ok());
        String handle = (String) w.call("authenticate", f("vaultDir", vault.toString(), "password", PASSWORD)).result().get("handle");
        WorkerProcess.Response imported = w.call("importTree", f("handle", handle, "sourceRoot", source.toString()));
        assertTrue(imported.ok(), () -> imported.code() + " " + imported.message());
        Path mountPoint = freeMountPoint();
        WorkerProcess.Response mount = w.call("mount", f("handle", handle, "mountPoint", mountPoint.toString()));
        assertTrue(mount.ok(), () -> "mount failed: " + mount.code() + " " + mount.message() + "\n" + w.stderr());
        return new Mounted(w, handle, mountPoint, vault);
    }

    /** Every vault path {@code listTree} reports, files and folders. */
    private static List<String> listed(WorkerProcess w, String handle) throws Exception {
        WorkerProcess.Response listed = w.call("listTree", f("handle", handle));
        assertTrue(listed.ok(), () -> listed.code() + " " + listed.message());
        return listed.events("entry").stream().map(e -> (String) e.get("path")).sorted().toList();
    }

    /**
     * The steps that made a long-named file unreadable for good with cryptofs 2.8.0
     * (docs/audit-2026-12-15.md, finding 1), on a real drive: another program still reads the old
     * file while an editor swaps in the new one and then saves again in place.
     */
    @Test
    void aFileSavedWhileTheOldOneIsStillOpenStaysReadable() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.writeString(source.resolve("seed.txt"), "synthetic");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        Map<String, String> expected = new TreeMap<>();
        expected.put("seed.txt", sha256("synthetic".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            Mounted m = mountImported(w, source);
            try {
                for (String name : List.of("short.txt", "L".repeat(146) + ".txt", "\u6587".repeat(60) + ".txt")) {
                    Path target = m.mountPoint().resolve(name);
                    Path backup = m.mountPoint().resolve("backup.txt");
                    Path temp = m.mountPoint().resolve("temp.txt");
                    byte[] saved = bytes(new Random(name.length()), 3000);
                    Files.write(target, bytes(new Random(1), 5000));
                    Files.write(temp, bytes(new Random(2), 5000));
                    try (FileChannel reader = FileChannel.open(target, StandardOpenOption.READ)) {
                        // ATOMIC_MOVE as editors rename: see aSubfolderRootShowsOnlyThatFolder.
                        Files.move(target, backup, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                        Files.move(temp, target, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                        try (FileChannel writer = FileChannel.open(target, StandardOpenOption.WRITE)) {
                            writer.write(ByteBuffer.wrap(saved), 0);
                            writer.truncate(saved.length);
                        }
                        assertTrue(reader.isOpen());
                    }
                    Files.delete(backup);
                    assertArrayEquals(saved, Files.readAllBytes(target), name.length() + " characters");
                    expected.put(name, sha256(saved));
                }
            } finally {
                unmountForCleanup(w, m.handle());
                assertGone(m.mountPoint());
            }
            WorkerProcess.Response listed = w.call("listTree", f("handle", m.handle(), "hashes", true));
            assertTrue(listed.ok(), () -> listed.code() + " " + listed.message());
            Map<String, String> files = new TreeMap<>();
            listed.events("entry").forEach(e -> files.put((String) e.get("path"), (String) e.get("sha256")));
            assertEquals(expected, files, "the saved versions are in the vault");
            assertTrue(w.call("shutdown").ok());
        }
    }

    /** Protocol section 4.11: a read-write mount writes a missing spare key file, a read-only one doesn't. */
    @Test
    void aReadWriteMountWritesAMissingSpareKeyFile() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            Mounted m = mountImported(w, source);
            unmountForCleanup(w, m.handle());
            assertGone(m.mountPoint());
            Path spare = m.vault().resolve("masterkey.cryptomator.lockwell-spare");
            byte[] live = Files.readAllBytes(m.vault().resolve("masterkey.cryptomator"));
            assertArrayEquals(live, Files.readAllBytes(spare));
            Files.delete(spare);
            for (boolean readOnly : new boolean[] {true, false}) {
                WorkerProcess.Response mount = w.call("mount",
                        f("handle", m.handle(), "mountPoint", m.mountPoint().toString(), "readOnly", readOnly));
                assertTrue(mount.ok(), () -> "mount failed: " + mount.code() + " " + mount.message() + "\n" + w.stderr());
                try {
                    assertEquals(!readOnly, Files.exists(spare));
                } finally {
                    unmountForCleanup(w, m.handle());
                    assertGone(m.mountPoint());
                }
            }
            assertArrayEquals(live, Files.readAllBytes(spare));
            assertTrue(w.call("shutdown").ok());
        }
    }

    /**
     * rmdir deletes only an empty folder. fuse-nio-adapter's deleted the folder's {@code ._*} and
     * {@code .DS_Store} files first, also when they were all it held, and macOS hides them on the
     * drive, so a tool that removes "empty" folders deleted protected files for good.
     */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void rmdirKeepsWhatAFolderHolds() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source.resolve("keep"));
        Files.createDirectories(source.resolve("empty"));
        Files.writeString(source.resolve("keep").resolve("._notes.txt"), "protected with the folder");
        Files.writeString(source.resolve("keep").resolve(".DS_Store"), "finder");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            Mounted m = mountImported(w, source);
            try {
                Path keep = m.mountPoint().resolve("keep");
                if (MountProviders.Os.current() == MountProviders.Os.MAC) {
                    assertEquals(List.of(), names(keep), "macOS hides them on the drive");
                }
                assertThrows(java.nio.file.DirectoryNotEmptyException.class, () -> Files.delete(keep));
                Files.delete(m.mountPoint().resolve("empty"));
                assertFalse(Files.exists(m.mountPoint().resolve("empty")));
            } finally {
                unmountForCleanup(w, m.handle());
                assertGone(m.mountPoint());
            }
            assertEquals(List.of("keep", "keep/.DS_Store", "keep/._notes.txt"), listed(w, m.handle()));
            assertTrue(w.call("shutdown").ok());
        }
    }

    /** chmod is accepted and changes nothing in storage: {@code chmod 000} could stop a later restore. */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void chmodLeavesTheEncryptedFilesAlone() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.writeString(source.resolve("a.txt"), "synthetic");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            Mounted m = mountImported(w, source);
            Map<Path, String> before = permissions(m.vault());
            try {
                Files.setPosixFilePermissions(m.mountPoint().resolve("a.txt"), PosixFilePermissions.fromString("---------"));
                assertEquals("synthetic", Files.readString(m.mountPoint().resolve("a.txt")));
            } finally {
                unmountForCleanup(w, m.handle());
                assertGone(m.mountPoint());
            }
            assertEquals(before, permissions(m.vault()));
            assertTrue(w.call("shutdown").ok());
        }
    }

    /**
     * The mode a program asks for when it makes a file reaches storage only with the owner's read
     * and write added. {@code 0444} (git's objects, files from archives) made {@code git add} fail,
     * and {@code 0000} or {@code 0200} left an encrypted file remove protection couldn't read.
     */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void aNewFilesModeKeepsItUsable() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.writeString(source.resolve("a.txt"), "synthetic");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        List<String> modes = List.of("r--r--r--", "-w-------", "---------");
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            Mounted m = mountImported(w, source);
            try {
                for (int i = 0; i < modes.size(); i++) {
                    Path file = m.mountPoint().resolve("made " + i + ".txt");
                    try (var channel = Files.newByteChannel(file, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(modes.get(i))))) {
                        channel.write(ByteBuffer.wrap(("made " + i).getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                    }
                    Files.writeString(file, " and changed", StandardOpenOption.APPEND);
                    assertEquals("made " + i + " and changed", Files.readString(file), modes.get(i));
                }
                gitCommitsIn(m.mountPoint());
            } finally {
                unmountForCleanup(w, m.handle());
                assertGone(m.mountPoint());
            }
            for (Map.Entry<Path, String> encrypted : permissions(m.vault()).entrySet()) {
                assertTrue(encrypted.getValue().startsWith("rw"), encrypted.toString());
            }
            Path restored = tmp.resolve("restored");
            WorkerProcess.Response exported = w.call("exportTree", f("handle", m.handle(), "destRoot", restored.toString()));
            assertTrue(exported.ok(), () -> exported.code() + " " + exported.message());
            assertEquals("made 2 and changed", Files.readString(restored.resolve("made 2.txt")));
            assertTrue(w.call("shutdown").ok());
        }
    }

    /**
     * {@code git init}, {@code add} and {@code commit} in {@code dir}, where git is installed.
     * macOS's {@code /usr/bin/git} is only a stub without the developer tools, which asks to
     * install them, so it's used only when they're there.
     */
    private void gitCommitsIn(Path dir) throws Exception {
        Path git = null;
        boolean macTools = Files.isDirectory(Path.of("/Library/Developer/CommandLineTools"))
                || Files.isDirectory(Path.of("/Applications/Xcode.app"));
        for (String candidate : List.of("/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git")) {
            boolean stub = candidate.equals("/usr/bin/git") && MountProviders.Os.current() == MountProviders.Os.MAC && !macTools;
            if (Files.isExecutable(Path.of(candidate)) && !stub) {
                git = Path.of(candidate);
                break;
            }
        }
        if (git == null) {
            return;
        }
        Files.writeString(dir.resolve("notes.txt"), "hello");
        for (List<String> args : List.of(List.of("init", "-q"), List.of("add", "notes.txt"), List.of("commit", "-q", "-m", "first"))) {
            List<String> command = new ArrayList<>();
            command.add(git.toString());
            command.addAll(args);
            ProcessBuilder builder = new ProcessBuilder(command).directory(dir.toFile()).redirectErrorStream(true);
            Map<String, String> env = builder.environment();
            env.put("HOME", tmp.toString());
            env.put("GIT_CONFIG_NOSYSTEM", "1");
            env.put("GIT_AUTHOR_NAME", "t");
            env.put("GIT_AUTHOR_EMAIL", "t@example.invalid");
            env.put("GIT_COMMITTER_NAME", "t");
            env.put("GIT_COMMITTER_EMAIL", "t@example.invalid");
            Process process = builder.start();
            assertTrue(process.waitFor(60, TimeUnit.SECONDS), "git " + args);
            String output = new String(readAll(process));
            assertEquals(0, process.exitValue(), () -> "git " + args + ": " + output);
        }
    }

    /**
     * A new link is refused as a file system without links refuses it ("Operation not permitted"),
     * not as an input/output error, and nothing is created.
     */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void linksAreRefusedAsUnsupported() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.writeString(source.resolve("a.txt"), "synthetic");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            Mounted m = mountImported(w, source);
            try {
                Path soft = m.mountPoint().resolve("soft");
                java.nio.file.FileSystemException refused = assertThrows(java.nio.file.FileSystemException.class,
                        () -> Files.createSymbolicLink(soft, Path.of("a.txt")));
                assertTrue(String.valueOf(refused.getReason()).contains("Operation not permitted"), refused.toString());
                Path hard = m.mountPoint().resolve("hard");
                IOException hardRefused = assertThrows(IOException.class, () -> Files.createLink(hard, m.mountPoint().resolve("a.txt")));
                assertFalse(hardRefused.toString().contains("Input/output error"), hardRefused.toString());
                assertFalse(Files.exists(soft, java.nio.file.LinkOption.NOFOLLOW_LINKS));
                assertFalse(Files.exists(hard));
            } finally {
                unmountForCleanup(w, m.handle());
                assertGone(m.mountPoint());
            }
            assertEquals(List.of("a.txt"), listed(w, m.handle()));
            assertTrue(w.call("shutdown").ok());
        }
    }

    /**
     * Protocol section 4.19: after {@code setReadOnly}, opening a file for writing without
     * writing, changing its times and making a folder are refused without counting as failed
     * writes. Only a change that would have saved data counts, so the lock doesn't report lost
     * changes that never happened.
     */
    @Test
    void aMountSwitchedToReadOnlyCountsOnlyLostChanges() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.writeString(source.resolve("a.txt"), "synthetic");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            Mounted m = mountImported(w, source);
            try {
                Path a = m.mountPoint().resolve("a.txt");
                assertEquals("synthetic", Files.readString(a));
                assertTrue(w.call("setReadOnly", f("handle", m.handle())).ok());
                assertThrows(IOException.class, () -> FileChannel.open(a, StandardOpenOption.WRITE).close());
                assertThrows(IOException.class, () -> Files.setLastModifiedTime(a, java.nio.file.attribute.FileTime.fromMillis(0)));
                assertThrows(IOException.class, () -> Files.createDirectory(m.mountPoint().resolve("folder")));
                assertEquals("synthetic", Files.readString(a), "reading still works");
                assertEquals(0L, failedWrites(w, m.handle()), "nothing was lost");
                assertThrows(IOException.class, () -> Files.writeString(m.mountPoint().resolve("new.txt"), "x"));
                assertEquals(1L, failedWrites(w, m.handle()), "a new file was meant to be saved");
            } finally {
                unmountForCleanup(w, m.handle());
                assertGone(m.mountPoint());
            }
            assertEquals(List.of("a.txt"), listed(w, m.handle()));
            assertTrue(w.call("shutdown").ok());
        }
    }

    private static long failedWrites(WorkerProcess w, String handle) throws Exception {
        WorkerProcess.Response activity = w.call("mountActivity", f("handle", handle));
        assertTrue(activity.ok(), () -> activity.code() + " " + activity.message());
        return ((Number) activity.result().get("failedWrites")).longValue();
    }

    private static Map<Path, String> permissions(Path vault) throws IOException {
        Map<Path, String> result = new TreeMap<>();
        try (var files = Files.walk(vault.resolve("d"))) {
            for (Path p : files.filter(Files::isRegularFile).toList()) {
                result.put(p, PosixFilePermissions.toString(Files.getPosixFilePermissions(p)));
            }
        }
        return result;
    }

    /**
     * Names remove protection can't restore are refused when a program makes them on the drive:
     * "Invalid argument" for a name that isn't portable, "File exists" for a twin in letter case.
     */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void namesThatCantBeRestoredAreRefusedOnTheDrive() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.writeString(source.resolve("Report.txt"), "synthetic");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            Mounted m = mountImported(w, source);
            try {
                for (String bad : List.of("Meeting 12:08.txt", "aux.c", "trailing.")) {
                    java.nio.file.FileSystemException refused = org.junit.jupiter.api.Assertions.assertThrows(
                            java.nio.file.FileSystemException.class, () -> Files.createFile(m.mountPoint().resolve(bad)), bad);
                    assertTrue(String.valueOf(refused.getReason()).contains("Invalid argument"), refused.toString());
                    assertThrows(java.nio.file.FileSystemException.class, () -> Files.createDirectory(m.mountPoint().resolve(bad)), bad);
                }
                assertThrows(java.nio.file.FileAlreadyExistsException.class, () -> Files.createFile(m.mountPoint().resolve("report.txt")));
                Files.writeString(m.mountPoint().resolve("draft.txt"), "draft");
                assertThrows(java.nio.file.FileSystemException.class,
                        () -> Files.move(m.mountPoint().resolve("draft.txt"), m.mountPoint().resolve("draft:1.txt")));
                Files.move(m.mountPoint().resolve("Report.txt"), m.mountPoint().resolve("REPORT.txt"));
            } finally {
                unmountForCleanup(w, m.handle());
                assertGone(m.mountPoint());
            }
            assertEquals(List.of("REPORT.txt", "draft.txt"), listed(w, m.handle()));
            Path restored = tmp.resolve("restored");
            WorkerProcess.Response exported = w.call("exportTree", f("handle", m.handle(), "destRoot", restored.toString()));
            assertTrue(exported.ok(), () -> exported.code() + " " + exported.message());
            assertTrue(w.call("shutdown").ok());
        }
    }

    /**
     * macOS: a volume ejected by force while a program has a file open ends its FUSE session
     * without a release, and fuse-nio-adapter closes the file itself afterwards. The unmount
     * must still answer {@code uncertain}: the program's next write fails.
     */
    @Test
    @EnabledOnOs(OS.MAC)
    void aForcedEjectWithAFileOpenIsUncertain() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source);
        Files.writeString(source.resolve("a.txt"), "synthetic");
        Files.createDirectories(tmp.resolve("jvm-errors"));
        try (WorkerProcess w = new WorkerProcess(tmp.resolve("jvm-errors"))) {
            Mounted m = mountImported(w, source);
            boolean mounted = true;
            FileChannel editor = FileChannel.open(m.mountPoint().resolve("a.txt"), StandardOpenOption.WRITE);
            try {
                editor.write(ByteBuffer.wrap("changed".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                Process eject = new ProcessBuilder(MacFuseMount.UMOUNT, "-f", m.mountPoint().toString())
                        .redirectErrorStream(true).start();
                assertTrue(eject.waitFor(30, TimeUnit.SECONDS));
                assertEquals(0, eject.exitValue(), () -> new String(readAll(eject)));
                WorkerProcess.Response unmount = w.call("unmount", f("handle", m.handle()));
                assertTrue(unmount.ok(), () -> unmount.code() + " " + unmount.message());
                assertEquals(false, unmount.result().get("mounted"));
                mounted = false;
                assertEquals("uncertain", unmount.result().get("status"), w::stderr);
            } finally {
                try {
                    editor.close();
                } catch (IOException ignored) {
                    // The volume is gone: the program's close may fail.
                }
                if (mounted) {
                    unmountForCleanup(w, m.handle());
                }
            }
            assertEquals("WRITE_OUTCOME_UNKNOWN", w.call("shutdown").code());
        }
    }

    private static byte[] readAll(Process p) {
        try {
            return p.getInputStream().readAllBytes();
        } catch (IOException e) {
            return new byte[0];
        }
    }

    /** {@code renameat2(AT_FDCWD, from, AT_FDCWD, to, flags)}: 0, or the errno it failed with. */
    @SuppressWarnings("restricted")
    private static int renameat2(Path from, Path to, int flags) throws Throwable {
        Linker linker = Linker.nativeLinker();
        StructLayout state = Linker.Option.captureStateLayout();
        MethodHandle call = linker.downcallHandle(linker.defaultLookup().findOrThrow("renameat2"),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
                Linker.Option.captureCallState("errno"));
        int atFdCwd = -100;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment captured = arena.allocate(state);
            int result = (int) call.invokeExact(captured, atFdCwd, arena.allocateFrom(from.toString()), atFdCwd,
                    arena.allocateFrom(to.toString()), flags);
            if (result == 0) {
                return 0;
            }
            return (int) state.varHandle(MemoryLayout.PathElement.groupElement("errno")).get(captured, 0L);
        }
    }

    private static List<String> names(Path dir) throws IOException {
        try (var entries = Files.list(dir)) {
            return entries.map(p -> p.getFileName().toString()).sorted().toList();
        }
    }

    private static String unmountStatus(WorkerProcess w, String handle) throws Exception {
        WorkerProcess.Response r = w.call("unmount", f("handle", handle));
        assertTrue(r.ok(), () -> "unmount failed: " + r.code() + " " + r.message());
        return (String) r.result().get("status");
    }

    /** Retries a graceful unmount for up to 60 seconds. Never forces. */
    private static void unmountForCleanup(WorkerProcess w, String handle) throws Exception {
        for (int attempt = 0; attempt < 20; attempt++) {
            WorkerProcess.Response response = w.call("unmount", f("handle", handle));
            if (response.ok() && Boolean.FALSE.equals(response.result().get("mounted"))) {
                return;
            }
        }
        throw new AssertionError("the test mount couldn't be removed. The worker keeps retrying until it exits.");
    }

    private static void assertGone(Path mountPoint) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (windows() ? Files.exists(mountPoint) : isMountedDir(mountPoint)) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError(mountPoint + " is still there after a clean unmount");
            }
            Thread.sleep(100);
        }
    }

    /** An empty private folder stays behind on Linux and macOS. Mounted, it holds the vault's files. */
    private static boolean isMountedDir(Path dir) {
        try (var entries = Files.list(dir)) {
            return entries.findAny().isPresent();
        } catch (IOException e) {
            return true;
        }
    }

    /**
     * Windows: the first letter in {@code lockwell_platform}'s order that isn't a drive, a DOS
     * device or a remembered network mapping. Elsewhere: a new empty private folder.
     */
    private Path freeMountPoint() throws Exception {
        if (!windows()) {
            Path dir = tmp.resolve("mnt");
            Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
            return dir;
        }
        Set<Character> used = new HashSet<>();
        for (Path root : FileSystems.getDefault().getRootDirectories()) {
            used.add(Character.toUpperCase(root.toString().charAt(0)));
        }
        for (char letter : LETTERS.toCharArray()) {
            Path root = Path.of(letter + ":\\");
            if (used.contains(letter) || Files.exists(root) || rememberedNetworkDrive(letter)) {
                continue;
            }
            return root;
        }
        throw new AssertionError("no free drive letter between D and Z");
    }

    private static boolean rememberedNetworkDrive(char letter) throws Exception {
        Path reg = Path.of(System.getenv().getOrDefault("SystemRoot", "C:\\Windows"), "System32", "reg.exe");
        Process p = new ProcessBuilder(reg.toString(), "query", "HKCU\\Network\\" + letter)
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .start();
        if (!p.waitFor(20, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            return true;
        }
        return p.exitValue() == 0;
    }

    private static byte[] bytes(Random random, int length) {
        byte[] data = new byte[length];
        random.nextBytes(data);
        return data;
    }

    private static String sha256(byte[] data) throws Exception {
        return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }
}
