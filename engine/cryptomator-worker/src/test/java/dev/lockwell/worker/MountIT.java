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
                // 7.0.1 reports none, so every file on the mount looks like the same file and the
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
