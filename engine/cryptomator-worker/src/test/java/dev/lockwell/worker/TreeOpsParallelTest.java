package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Files are copied and hashed several at once ({@link TreeOps#THREADS}). What the client sees
 * must stay what it was when they were done 1 at a time: every entry in walk order, each file
 * with the hash of exactly the bytes read, folder times set after their contents, and the first
 * failing entry in walk order as the error, even when a later one fails sooner.
 */
class TreeOpsParallelTest {

    private static final char[] PASSWORD = "parallel test password".toCharArray();
    private static final HexFormat HEX = HexFormat.of();

    @TempDir
    Path tmp;

    @Test
    void entriesComeInWalkOrderWithTheHashOfTheBytesRead() throws Exception {
        assertTrue(TreeOps.THREADS >= 1);
        Map<String, byte[]> files = sampleTree();
        Path source = tmp.resolve("source");
        for (Map.Entry<String, byte[]> file : files.entrySet()) {
            Path path = source.resolve(file.getKey());
            Files.createDirectories(path.getParent());
            Files.write(path, file.getValue());
        }
        // Folder times are set last, so each folder keeps the time it was given.
        List<Path> folders = new ArrayList<>();
        try (var walk = Files.walk(source)) {
            walk.filter(Files::isDirectory).filter(p -> !p.equals(source)).forEach(folders::add);
        }
        for (int i = 0; i < folders.size(); i++) {
            Files.setLastModifiedTime(folders.get(i), FileTime.fromMillis(1_600_000_000_000L + i * 1000L));
        }
        List<String> order = walkOrder(source);

        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path vault = tmp.resolve("vault");
        vaults.initialize(vault, PASSWORD.clone());
        try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
            ByteArrayOutputStream imported = new ByteArrayOutputStream();
            Map<String, Object> totals = new TreeOps(new OpContext(1, new AtomicBoolean(), new Protocol(imported)))
                    .copyTree(source, fs.getPath("/"), TreeOps.Direction.IMPORT, source, vault);
            check(entries(imported), order, files, source);
            assertEquals((long) files.size(), ((Number) totals.get("files")).longValue());
            assertEquals((long) folders.size(), ((Number) totals.get("dirs")).longValue());
            assertEquals(files.values().stream().mapToLong(b -> b.length).sum(), ((Number) totals.get("bytes")).longValue());

            ByteArrayOutputStream listed = new ByteArrayOutputStream();
            new TreeOps(new OpContext(2, new AtomicBoolean(), new Protocol(listed))).listTree(fs.getPath("/"), true, vault);
            check(entries(listed), order, files, source);
        }
    }

    @Test
    void theFirstDamagedFileInWalkOrderIsTheErrorEvenWhenALaterOneFailsSooner() throws Exception {
        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path vault = tmp.resolve("vault");
        vaults.initialize(vault, PASSWORD.clone());
        try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
            byte[] big = new byte[12 * 1024 * 1024];
            new Random(1).nextBytes(big);
            Files.createDirectories(fs.getPath("/a"));
            Files.createDirectories(fs.getPath("/z"));
            Files.writeString(fs.getPath("/a/0-fine.txt"), "fine");
            Files.write(fs.getPath("/a/1-early-big.bin"), big);
            for (int i = 0; i < 8; i++) {
                Files.writeString(fs.getPath("/z/" + i + ".txt"), "small " + i);
            }
            // The big file's damage is at its end, so it's found late. The small one's at once.
            damage(fs.getCiphertextPath(fs.getPath("/a/1-early-big.bin")));
            damage(fs.getCiphertextPath(fs.getPath("/z/7.txt")));
            for (int run = 0; run < 3; run++) {
                Path dest = Files.createDirectory(tmp.resolve("restored" + run));
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                TreeOps ops = new TreeOps(new OpContext(3, new AtomicBoolean(), new Protocol(out)));
                WorkerException e = assertThrows(WorkerException.class,
                        () -> ops.copyTree(fs.getPath("/"), dest, TreeOps.Direction.EXPORT, vault, dest));
                assertEquals("a/1-early-big.bin", e.path(), "run " + run);
                List<String> reported = entries(out).stream().map(m -> (String) m.get("path")).toList();
                assertEquals(List.of("a", "a/0-fine.txt"), reported, "what comes before the failed entry, nothing after it");
            }
        }
    }

    /** Runs {@code seen} with each line before it's written. */
    private static final class Lines extends OutputStream {
        private final ByteArrayOutputStream line = new ByteArrayOutputStream();
        private final List<Map<String, Object>> lines = Collections.synchronizedList(new ArrayList<>());
        private final Consumer<Map<String, Object>> seen;

        Lines(Consumer<Map<String, Object>> seen) {
            this.seen = seen;
        }

        @Override
        public void write(int b) {
            if (b == '\n') {
                Map<String, Object> event = TestJson.object(line.toString(StandardCharsets.UTF_8));
                line.reset();
                seen.accept(event);
                lines.add(event);
            } else {
                line.write(b);
            }
        }

        int count(String event) {
            synchronized (lines) {
                return (int) lines.stream().filter(l -> event.equals(l.get("event"))).count();
            }
        }
    }

    /**
     * A folder's time is set as soon as everything in it is written, not at the end of the walk.
     * Until then a huge tree kept every folder and every name in it in memory, and the times of
     * many folders on slow storage were set without a line to the client.
     */
    @Test
    void aFolderIsFinishedBeforeTheWalkReportsWhatComesAfterIt() throws Exception {
        Path source = Files.createDirectory(tmp.resolve("source"));
        Path dest = Files.createDirectory(tmp.resolve("dest"));
        for (String folder : List.of("a", "b", "c")) {
            Files.createDirectories(source.resolve(folder).resolve("sub"));
            Files.writeString(source.resolve(folder).resolve("1.txt"), folder);
            Files.writeString(source.resolve(folder).resolve("sub").resolve("2.txt"), folder);
        }
        FileTime time = FileTime.fromMillis(1_500_000_000_000L);
        for (String folder : List.of("a/sub", "a", "b/sub", "b", "c/sub", "c")) {
            Files.setLastModifiedTime(source.resolve(folder), time);
        }
        List<String> checked = new ArrayList<>();
        Map<String, String> finishedBy = Map.of("b", "a", "c", "b", "b/1.txt", "a/sub");
        Lines out = new Lines(event -> {
            if ("entry".equals(event.get("event")) && finishedBy.containsKey((String) event.get("path"))) {
                String before = finishedBy.get((String) event.get("path"));
                try {
                    assertEquals(time, Files.getLastModifiedTime(dest.resolve(before)), before + " before " + event.get("path"));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
                checked.add(before);
            }
        });
        new TreeOps(new OpContext(1, new AtomicBoolean(), new Protocol(out)))
                .copyTree(source, dest, TreeOps.Direction.IMPORT, source, dest);
        assertEquals(List.of("a", "a/sub", "b"), checked);
        for (String folder : List.of("a", "a/sub", "b", "b/sub", "c", "c/sub")) {
            assertEquals(time, Files.getLastModifiedTime(dest.resolve(folder)), folder);
        }
    }

    /** The threads that copy files. */
    private static List<Thread> fileThreads() {
        return Thread.getAllStackTraces().keySet().stream().filter(t -> t.getName().startsWith("lockwell-files-")).toList();
    }

    /**
     * Storage that stops answering in the middle of a copy. Nothing changes, so no line is written
     * and the client's stall timer runs. A cancel is answered, although the file job is still stuck,
     * and once storage answers the job ends without touching anything.
     */
    @Test
    void aCopyStuckInStorageIsSilentAndCanBeCancelled() throws Exception {
        Path source = Files.createDirectory(tmp.resolve("source"));
        Path dest = Files.createDirectory(tmp.resolve("dest"));
        Files.writeString(source.resolve("1-fine.txt"), "fine");
        Files.writeString(source.resolve("2-stuck.txt"), "stuck");
        Files.writeString(source.resolve("3-later.txt"), "later");
        CountDownLatch stuck = new CountDownLatch(1);
        CountDownLatch answer = new CountDownLatch(1);
        HookedStorage storage = new HookedStorage();
        storage.beforeOpen = path -> {
            if (path.endsWith("2-stuck.txt")) {
                stuck.countDown();
                try {
                    answer.await();
                } catch (InterruptedException e) {
                    throw new IOException("the stuck job was interrupted", e);
                }
            }
        };
        AtomicBoolean cancelled = new AtomicBoolean();
        Lines out = new Lines(event -> { });
        OpContext ctx = new OpContext(1, cancelled, new Protocol(out));
        Path src = storage.path(source);
        AtomicReference<WorkerException> error = new AtomicReference<>();
        Thread walk = new Thread(() -> error.set(assertThrows(WorkerException.class, () -> new TreeOps(ctx, null, false, 300)
                .copyTree(src, dest, TreeOps.Direction.IMPORT, src, dest))));
        walk.start();
        try {
            assertTrue(stuck.await(20, TimeUnit.SECONDS));
            Thread.sleep(800);
            int lines = out.count("progress");
            Thread.sleep(1500);
            assertEquals(lines, out.count("progress"), "nothing changed, so nothing is written");
            assertTrue(walk.isAlive(), "it waits until someone gives up on it");

            long started = System.nanoTime();
            cancelled.set(true);
            walk.join(10_000);
            assertFalse(walk.isAlive(), "the cancel is answered while the job is stuck");
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 5_000);
            assertEquals(ErrorCode.CANCELLED, error.get().code());
            assertTrue(ctx.hasStuckJob());
            assertEquals(1, fileThreads().size(), "only the stuck job is left");
        } finally {
            answer.countDown();
        }
        for (Thread left : fileThreads()) {
            left.join(10_000);
            assertFalse(left.isAlive());
        }
        assertFalse(Files.exists(dest.resolve("2-stuck.txt")), "a job that comes back late creates nothing");
        assertEquals(1, out.count("entry"));
    }

    /**
     * A big file is flushed as it's copied. A single flush of many GB at the end is silent for
     * minutes on a slow disk, and the client would take that for storage that stopped answering.
     */
    @Test
    void aBigFileIsFlushedAsItIsCopied() throws Exception {
        Path source = tmp.resolve("big.bin");
        long size = TreeOps.FLUSH_EVERY_BYTES + 1;
        try (FileChannel ch = FileChannel.open(source, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ch.write(ByteBuffer.allocate(1), size - 1);
        }
        List<Long> flushedAt = Collections.synchronizedList(new ArrayList<>());
        HookedStorage storage = new HookedStorage();
        storage.opened = (path, channel) -> new HookedStorage.Forwarding(channel) {
            @Override
            public void force(boolean metaData) throws IOException {
                flushedAt.add(channel.position());
                super.force(metaData);
            }
        };
        OpContext ctx = new OpContext(1, new AtomicBoolean(), new Protocol(new ByteArrayOutputStream()));
        new TreeOps(ctx).copyOneFile(source, storage.path(tmp.resolve("copy.bin")), "copy.bin",
                TreeOps.Times.of(Files.readAttributes(source, BasicFileAttributes.class)), TreeOps.Direction.IMPORT, tmp, tmp);
        assertEquals(size, Files.size(tmp.resolve("copy.bin")));
        assertEquals(List.of(TreeOps.FLUSH_EVERY_BYTES, size), flushedAt.subList(0, 2));
    }

    /** A job that is only slow isn't given up on when another file fails: it ends before the answer. */
    @Test
    void aSlowJobIsWaitedForWhenAnotherFileFails() throws Exception {
        Path source = Files.createDirectory(tmp.resolve("source"));
        Path dest = Files.createDirectory(tmp.resolve("dest"));
        Files.writeString(source.resolve("1-fails.txt"), "fails");
        Files.writeString(source.resolve("2-slow.txt"), "slow");
        CountDownLatch slow = new CountDownLatch(1);
        HookedStorage storage = new HookedStorage();
        storage.beforeOpen = path -> {
            try {
                if (path.endsWith("2-slow.txt")) {
                    slow.countDown();
                    Thread.sleep(1200);
                } else if (path.endsWith("1-fails.txt")) {
                    assertTrue(TreeOps.THREADS == 1 || slow.await(20, TimeUnit.SECONDS));
                    throw new java.nio.file.AccessDeniedException(path.toString());
                }
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
        };
        OpContext ctx = new OpContext(1, new AtomicBoolean(), new Protocol(new ByteArrayOutputStream()));
        Path src = storage.path(source);
        WorkerException e = assertThrows(WorkerException.class, () -> new TreeOps(ctx, null, false, 100)
                .copyTree(src, dest, TreeOps.Direction.IMPORT, src, dest));
        assertEquals(ErrorCode.PERMISSION_DENIED, e.code());
        assertEquals("1-fails.txt", e.path());
        assertFalse(ctx.hasStuckJob());
        assertEquals(List.of(), fileThreads());
    }

    /**
     * Creation times go into the vault and back out, for files and folders, next to the
     * modification times, which they never change. Linux can't set a creation time.
     */
    @Test
    @EnabledOnOs({OS.WINDOWS, OS.MAC})
    void creationTimesAreKept() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source.resolve("folder"));
        Files.writeString(source.resolve("folder").resolve("file.txt"), "synthetic");
        Files.writeString(source.resolve("copied.txt"), "its content is older than the file itself");
        Map<String, TreeOps.Times> times = Map.of(
                "folder/file.txt", new TreeOps.Times(FileTime.fromMillis(1_600_000_000_000L), FileTime.fromMillis(1_400_000_000_000L)),
                "copied.txt", new TreeOps.Times(FileTime.fromMillis(1_300_000_000_000L), FileTime.fromMillis(1_650_000_000_000L)),
                "folder", new TreeOps.Times(FileTime.fromMillis(1_550_000_000_000L), FileTime.fromMillis(1_450_000_000_000L)));
        for (String name : List.of("folder/file.txt", "copied.txt", "folder")) {
            TreeOps.setTimes(source.resolve(name), times.get(name), source);
        }
        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path vault = tmp.resolve("vault");
        vaults.initialize(vault, PASSWORD.clone());
        VaultOps.Opened opened = vaults.authenticate(vault, PASSWORD.clone());
        Path dest = Files.createDirectory(tmp.resolve("dest"));
        try (CryptoFileSystem fs = opened.fs()) {
            OpContext ctx = new OpContext(1, new AtomicBoolean(), new Protocol(new ByteArrayOutputStream()));
            new TreeOps(ctx).copyTree(source, fs.getPath("/"), TreeOps.Direction.IMPORT, source, vault);
            checkTimes(times, fs.getPath("/"));
            // Protecting a folder reads the copy back before the original is deleted.
            new TreeOps(ctx, opened.sizes(), false).listTree(fs.getPath("/"), true, vault);
            checkTimes(times, fs.getPath("/"));
            new TreeOps(ctx, opened.sizes(), false).copyTree(fs.getPath("/"), dest, TreeOps.Direction.EXPORT, vault, dest);
            checkTimes(times, dest);

            Session session = new Session("0".repeat(32), vault, opened);
            FileOps.exportFile(session, "copied.txt", dest.resolve("single.txt").toString(), ctx);
            assertEquals(times.get("copied.txt"), TreeOps.Times.of(Files.readAttributes(dest.resolve("single.txt"), BasicFileAttributes.class)));
        }
    }

    /**
     * On macOS, closing a vault file that was only read moves a creation time that is later than
     * the last-modified time back to it, as a copied or downloaded file has. Every way the worker
     * reads a vault file puts it back.
     */
    @Test
    @EnabledOnOs({OS.WINDOWS, OS.MAC})
    void readingAVaultFileKeepsItsCreationTimeOnMacOs() throws Exception {
        Path source = Files.createDirectory(tmp.resolve("source"));
        Files.writeString(source.resolve("copied.txt"), "its content is older than the file itself");
        Map<String, TreeOps.Times> times = Map.of("copied.txt",
                new TreeOps.Times(FileTime.fromMillis(1_300_000_000_000L), FileTime.fromMillis(1_650_000_000_000L)));
        TreeOps.setTimes(source.resolve("copied.txt"), times.get("copied.txt"), source);
        Path vault = tmp.resolve("vault");
        new VaultOps(new MasterkeyFiles(new SecureRandom())).initialize(vault, PASSWORD.clone());
        HookedStorage storage = new HookedStorage();
        storage.timesLikeMacOs = true;
        OpContext ctx = new OpContext(1, new AtomicBoolean(), new Protocol(new ByteArrayOutputStream()));
        try (CryptoFileSystem fs = storage.openVault(vault, PASSWORD.clone())) {
            Path root = fs.getPath("/");
            likeMacOs(ctx).copyTree(source, root, TreeOps.Direction.IMPORT, source, vault);
            checkTimes(times, root);
            likeMacOs(ctx).listTree(root, true, vault);
            checkTimes(times, root);
            Path dest = Files.createDirectory(tmp.resolve("dest"));
            likeMacOs(ctx).copyTree(root, dest, TreeOps.Direction.EXPORT, vault, dest);
            checkTimes(times, dest);
            checkTimes(times, root);
            Path single = Files.createDirectory(tmp.resolve("single"));
            Path file = root.resolve("copied.txt");
            likeMacOs(ctx).copyOneFile(file, single.resolve("copied.txt"), "copied.txt",
                    TreeOps.Times.of(Files.readAttributes(file, BasicFileAttributes.class)), TreeOps.Direction.EXPORT, vault, single);
            checkTimes(times, single);
            checkTimes(times, root);
        }
    }

    private static TreeOps likeMacOs(OpContext ctx) {
        TreeOps ops = new TreeOps(ctx);
        ops.readingMovesCreated = true;
        return ops;
    }

    private static void checkTimes(Map<String, TreeOps.Times> times, Path root) throws IOException {
        for (Map.Entry<String, TreeOps.Times> entry : times.entrySet()) {
            BasicFileAttributes attrs = Files.readAttributes(root.resolve(entry.getKey()), BasicFileAttributes.class);
            assertEquals(entry.getValue(), TreeOps.Times.of(attrs), entry.getKey());
        }
    }

    /** Folders, then a mix of empty, small and multi-MiB files, so the copies finish out of order. */
    private static Map<String, byte[]> sampleTree() {
        Random random = new Random(42);
        int[] sizes = {0, 1, 700, 1_200_000, 33 * 1024, 5};
        Map<String, byte[]> files = new TreeMap<>();
        for (int d = 0; d < 4; d++) {
            for (int f = 0; f < 12; f++) {
                byte[] data = new byte[sizes[(d + f) % sizes.length]];
                random.nextBytes(data);
                files.put("d" + d + "/sub" + (f % 2) + "/f" + String.format("%02d", f) + ".bin", data);
            }
        }
        files.put("top.txt", "top".getBytes(StandardCharsets.UTF_8));
        return files;
    }

    private static void check(List<Map<String, Object>> entries, List<String> order, Map<String, byte[]> files,
                              Path source) throws Exception {
        assertEquals(order, entries.stream().map(e -> (String) e.get("path")).toList());
        for (Map<String, Object> entry : entries) {
            String path = (String) entry.get("path");
            long mtime = Files.getLastModifiedTime(source.resolve(path)).toMillis();
            assertEquals(mtime, ((Number) entry.get("mtimeMs")).longValue(), path);
            byte[] data = files.get(path);
            if (data == null) {
                assertEquals("dir", entry.get("kind"), path);
                continue;
            }
            assertEquals("file", entry.get("kind"), path);
            assertEquals((long) data.length, ((Number) entry.get("size")).longValue(), path);
            assertEquals(HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(data)), entry.get("sha256"), path);
        }
    }

    /** The walk order of protocol section 4.4: names sorted, a folder before what's in it. */
    private static List<String> walkOrder(Path root) throws IOException {
        List<String> order = new ArrayList<>();
        walk(root, "", order);
        return order;
    }

    private static void walk(Path dir, String rel, List<String> order) throws IOException {
        List<String> names = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            for (Path p : ds) {
                names.add(p.getFileName().toString());
            }
        }
        Collections.sort(names);
        for (String name : names) {
            String child = rel.isEmpty() ? name : rel + "/" + name;
            order.add(child);
            if (Files.isDirectory(dir.resolve(name))) {
                walk(dir.resolve(name), child, order);
            }
        }
    }

    private static List<Map<String, Object>> entries(ByteArrayOutputStream out) {
        List<Map<String, Object>> result = new ArrayList<>();
        for (String line : out.toString(StandardCharsets.UTF_8).split("\n")) {
            if (!line.isEmpty()) {
                Map<String, Object> event = TestJson.object(line);
                if ("entry".equals(event.get("event"))) {
                    result.add(event);
                }
            }
        }
        return result;
    }

    /** Flips a byte near the end of an encrypted file, so only its last chunk fails its check. */
    private static void damage(Path ciphertext) throws IOException {
        try (FileChannel ch = FileChannel.open(ciphertext, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            long at = ch.size() - 20;
            ByteBuffer one = ByteBuffer.allocate(1);
            ch.read(one, at);
            byte flipped = (byte) (one.get(0) ^ 0x5a);
            ch.write(ByteBuffer.wrap(new byte[] {flipped}), at);
        }
    }
}
