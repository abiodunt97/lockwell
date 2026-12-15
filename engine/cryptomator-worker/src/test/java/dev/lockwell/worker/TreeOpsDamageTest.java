package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code skipDamaged} of {@code listTree} and {@code exportTree} (protocol sections 4.5 and 4.6):
 * everything that can be read is listed and restored, what is damaged is named, and an error of
 * the storage itself still stops the walk.
 */
class TreeOpsDamageTest {

    private static final char[] PASSWORD = "damage test password".toCharArray();
    private static final int HEADER = 68;
    private static final int BLOCK = 32 * 1024 + 28;
    private static final String LONG_DAMAGED = "L".repeat(200) + ".txt";
    private static final String LONG_LOST = "M".repeat(200) + ".txt";
    private static final String LONG_FOLDER = "N".repeat(200);

    @TempDir
    Path tmp;
    private final VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
    private Path vault;
    private StoredSizes sizes;
    private final Map<String, byte[]> good = new TreeMap<>();

    @BeforeEach
    void createVault() throws Exception {
        vault = tmp.resolve("vault");
        vaults.initialize(vault, PASSWORD.clone());
        byte[] big = new byte[100_000];
        new Random(5).nextBytes(big);
        Map<String, byte[]> all = new TreeMap<>();
        for (String name : List.of("a-good.txt", "c-header.txt", "e-nothing.txt", "g-folder/inside.txt", "h-folder/inside.txt",
                "i-folder/inside.txt", "j-good/sub/inside.txt", LONG_DAMAGED, LONG_LOST, LONG_FOLDER + "/inside.txt", "z-good.txt")) {
            all.put(name, ("content of " + name).getBytes(StandardCharsets.UTF_8));
        }
        all.put("b-content.bin", big);
        all.put("d-cut.bin", big);
        all.put("f-empty.txt", new byte[0]);
        all.put("j-good/big.bin", big);
        VaultOps.Opened opened = vaults.authenticate(vault, PASSWORD.clone());
        sizes = opened.sizes();
        try (CryptoFileSystem fs = opened.fs()) {
            for (Map.Entry<String, byte[]> file : all.entrySet()) {
                Path path = fs.getPath("/" + file.getKey());
                Files.createDirectories(path.getParent());
                Files.write(path, file.getValue());
            }
        }
        for (String name : List.of("a-good.txt", "f-empty.txt", "j-good/big.bin", "j-good/sub/inside.txt", "z-good.txt")) {
            good.put(name, all.get(name));
        }
    }

    /** 1 way to damage an item, and what the item is. */
    private enum Damage {
        CONTENT("b-content.bin", "file"),
        HEADER_BYTE("c-header.txt", "file"),
        CUT_SHORT("d-cut.bin", "file"),
        NOTHING_STORED("e-nothing.txt", "file"),
        EMPTY_RECORD("g-folder", "dir"),
        CONTENT_FOLDER_GONE("h-folder", "dir"),
        RECORD_GONE("i-folder", "dir"),
        EMPTY_LONG_RECORD(LONG_FOLDER, "dir"),
        LONG_CONTENT(LONG_DAMAGED, "file"),
        LONG_CONTENT_GONE(LONG_LOST, "file");

        final String path;
        final String kind;

        Damage(String path, String kind) {
            this.path = path;
            this.kind = kind;
        }

        /** True for a folder that cryptofs leaves out of every listing. */
        boolean hidden() {
            return this == EMPTY_RECORD || this == EMPTY_LONG_RECORD || this == CONTENT_FOLDER_GONE;
        }
    }

    /** The stored item of {@code name} in the vault's root: its {@code .c9r} file or folder, or {@code .c9s} folder. */
    private static Path node(CryptoFileSystem fs, String name) throws IOException {
        try (DirectoryStream<Path> nodes = Files.newDirectoryStream(fs.getCiphertextPath(fs.getPath("/")), VaultAudit::isItem)) {
            for (Path node : nodes) {
                if (name.equals(TreeOps.cleartextName(fs, node, node.getParent()))) {
                    return node;
                }
            }
        }
        throw new AssertionError("not stored: " + name);
    }

    private static void flip(Path file, long at) throws IOException {
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            ByteBuffer one = ByteBuffer.allocate(1);
            ch.read(one, at);
            ch.write(ByteBuffer.wrap(new byte[] {(byte) (one.get(0) ^ 0x5a)}), at);
        }
    }

    private static void deleteTree(Path root) throws IOException {
        try (Stream<Path> all = Files.walk(root)) {
            for (Path p : all.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(p);
            }
        }
    }

    private void apply(Damage... kinds) throws Exception {
        try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
            for (Damage kind : kinds) {
                Path node = node(fs, kind.path);
                switch (kind) {
                    case CONTENT -> flip(node, Files.size(node) - 20);
                    case HEADER_BYTE -> flip(node, 30);
                    case CUT_SHORT -> {
                        try (FileChannel ch = FileChannel.open(node, StandardOpenOption.WRITE)) {
                            ch.truncate(HEADER + 2L * BLOCK + 10);
                        }
                    }
                    case NOTHING_STORED -> Files.write(node, new byte[0]);
                    case EMPTY_RECORD, EMPTY_LONG_RECORD -> Files.write(node.resolve("dir.c9r"), new byte[0]);
                    case CONTENT_FOLDER_GONE -> deleteTree(fs.getCiphertextPath(fs.getPath("/" + kind.path)));
                    case RECORD_GONE -> Files.delete(node.resolve("dir.c9r"));
                    case LONG_CONTENT -> flip(node.resolve("contents.c9r"), HEADER + 14);
                    case LONG_CONTENT_GONE -> Files.delete(node.resolve("contents.c9r"));
                }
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

    private TreeOps ops(ByteArrayOutputStream out, boolean skipDamaged) {
        return new TreeOps(new OpContext(1, new AtomicBoolean(), new Protocol(out)), sizes, skipDamaged);
    }

    /** What the client checks: the counts match the entries, and every damaged entry says so and nothing more. */
    private void check(List<Map<String, Object>> entries, Map<String, Object> totals, List<Damage> damage) {
        Map<String, String> damaged = new TreeMap<>();
        long files = 0;
        long dirs = 0;
        long bytes = 0;
        List<String> paths = new ArrayList<>();
        for (Map<String, Object> entry : entries) {
            String path = (String) entry.get("path");
            paths.add(path);
            boolean file = "file".equals(entry.get("kind"));
            files += file ? 1 : 0;
            dirs += file ? 0 : 1;
            bytes += file ? ((Number) entry.get("size")).longValue() : 0;
            if (entry.containsKey("damaged")) {
                assertEquals(true, entry.get("damaged"));
                assertNull(entry.get("sha256"), path);
                damaged.put(path, (String) entry.get("kind"));
            } else if (file) {
                assertTrue(entry.containsKey("sha256"), path);
                assertEquals((long) good.get(path).length, ((Number) entry.get("size")).longValue(), path);
            }
        }
        Map<String, String> expected = new TreeMap<>();
        damage.forEach(d -> expected.put(d.path, d.kind));
        assertEquals(expected, damaged);
        assertEquals(new TreeSet<>(paths).size(), paths.size(), "each path once");
        assertTrue(paths.containsAll(good.keySet()), "everything else is there");
        assertTrue(paths.stream().noneMatch(p -> p.matches("([ghi]-folder|N+)/.*")), "nothing inside a damaged folder");
        assertEquals(files, ((Number) totals.get("files")).longValue());
        assertEquals(dirs, ((Number) totals.get("dirs")).longValue());
        assertEquals(bytes, ((Number) totals.get("bytes")).longValue());
        assertEquals((long) damage.size(), ((Number) totals.get("damagedEntries")).longValue());
    }

    @Test
    void everythingThatCanBeReadIsListedAndRestored() throws Exception {
        apply(Damage.values());
        List<Damage> all = List.of(Damage.values());
        try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
            ByteArrayOutputStream listed = new ByteArrayOutputStream();
            Map<String, Object> totals = ops(listed, true).listTree(fs.getPath("/"), true, vault);
            check(entries(listed), totals, all);
            List<String> order = entries(listed).stream().map(e -> (String) e.get("path")).toList();
            assertEquals(order.stream().filter(p -> !p.contains("/")).sorted().toList(),
                    order.stream().filter(p -> !p.contains("/")).toList(), "damaged folders keep their place in the walk");

            Path dest = Files.createDirectory(tmp.resolve("restored"));
            ByteArrayOutputStream exported = new ByteArrayOutputStream();
            totals = ops(exported, true).copyTree(fs.getPath("/"), dest, TreeOps.Direction.EXPORT, vault, dest);
            check(entries(exported), totals, all);
            assertEquals(order, entries(exported).stream().map(e -> (String) e.get("path")).toList());
            List<String> restored = new ArrayList<>();
            try (Stream<Path> walk = Files.walk(dest)) {
                for (Path p : walk.filter(p -> !p.equals(dest)).toList()) {
                    String rel = dest.relativize(p).toString().replace('\\', '/');
                    if (Files.isDirectory(p)) {
                        assertTrue(rel.startsWith("j-good"), "no folder for a damaged one: " + rel);
                    } else {
                        restored.add(rel);
                        assertArrayEquals(good.get(rel), Files.readAllBytes(p), rel);
                    }
                }
            }
            assertEquals(new ArrayList<>(good.keySet()), restored.stream().sorted().toList(), "nothing of a damaged entry is left");
        }
    }

    /** Without the option the first damaged item in walk order stops the walk, and the error names it. */
    @Test
    void withoutTheOptionTheErrorNamesTheDamagedEntry() throws Exception {
        for (Damage kind : Damage.values()) {
            deleteTree(vault);
            good.clear();
            createVault();
            apply(kind);
            try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
                Path dest = Files.createDirectory(tmp.resolve("restored-" + kind));
                if (kind.hidden()) {
                    // cryptofs never shows these. auditVault finds them before anything is deleted.
                    ops(new ByteArrayOutputStream(), false).listTree(fs.getPath("/"), true, vault);
                    continue;
                }
                WorkerException e = assertThrows(WorkerException.class,
                        () -> ops(new ByteArrayOutputStream(), false).listTree(fs.getPath("/"), true, vault), kind.toString());
                assertEquals(ErrorCode.VERIFICATION_FAILED, e.code(), kind + ": " + e.getMessage());
                assertEquals(kind.path, e.path(), kind.toString());
                assertFalse(e.getMessage().contains(kind.path), "the message never names it");
                e = assertThrows(WorkerException.class, () -> ops(new ByteArrayOutputStream(), false)
                        .copyTree(fs.getPath("/"), dest, TreeOps.Direction.EXPORT, vault, dest), kind.toString());
                assertEquals(ErrorCode.VERIFICATION_FAILED, e.code(), kind.toString());
                assertEquals(kind.path, e.path(), kind.toString());
            }
        }
    }

    /** A single file copied out of the vault is checked the same way: a file cut short isn't an empty one. */
    @Test
    void aFileCutShortIsNeverRestoredAsAnEmptyOne() throws Exception {
        apply(Damage.CUT_SHORT);
        VaultOps.Opened opened = vaults.authenticate(vault, PASSWORD.clone());
        try (CryptoFileSystem fs = opened.fs()) {
            assertEquals(0, Files.readAllBytes(fs.getPath("/d-cut.bin")).length, "cryptofs reads it as an empty file");
            Session session = new Session("0".repeat(32), vault, opened);
            OpContext ctx = new OpContext(2, new AtomicBoolean(), new Protocol(new ByteArrayOutputStream()));
            WorkerException e = assertThrows(WorkerException.class,
                    () -> FileOps.exportFile(session, "d-cut.bin", tmp.resolve("out.bin").toString(), ctx));
            assertEquals(ErrorCode.VERIFICATION_FAILED, e.code());
            FileOps.exportFile(session, "f-empty.txt", tmp.resolve("empty.txt").toString(), ctx);
            assertEquals(0, Files.size(tmp.resolve("empty.txt")));
        }
    }

    /** A folder that a program makes on the mount between the listing and the look at the storage is no damage. */
    @Test
    void aFolderMadeDuringTheWalkIsntDamaged() throws Exception {
        apply(Damage.EMPTY_RECORD);
        HookedStorage storage = new HookedStorage();
        try (CryptoFileSystem fs = storage.openVault(vault, PASSWORD.clone())) {
            String record = node(fs, "g-folder").resolve("dir.c9r").toString();
            AtomicBoolean listed = new AtomicBoolean();
            storage.beforeOpen = path -> {
                // The listing reads the damaged record once, so a folder appears right after.
                if (path.toString().equals(record) && listed.compareAndSet(false, true)) {
                    Files.createDirectory(fs.getPath("/new-folder"));
                }
            };
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            Map<String, Object> totals = ops(out, true).listTree(fs.getPath("/"), false, vault);
            assertTrue(Files.isDirectory(fs.getPath("/new-folder")));
            assertEquals(1L, totals.get("damagedEntries"));
            assertEquals(List.of("g-folder"), entries(out).stream().filter(e -> e.containsKey("damaged")).map(e -> e.get("path")).toList());
        }
    }

    /** Storage that goes away, fails or refuses isn't damage: the walk stops, and nothing is called damaged. */
    @Test
    void anErrorOfTheStorageStillStopsTheWalk() throws Exception {
        apply(Damage.EMPTY_RECORD);
        HookedStorage storage = new HookedStorage();
        try (CryptoFileSystem fs = storage.openVault(vault, PASSWORD.clone())) {
            Path unreadable = node(fs, "b-content.bin");
            storage.opened = (path, channel) -> !path.toString().equals(unreadable.toString()) ? channel
                    : new HookedStorage.Forwarding(channel) {
                        @Override
                        public int read(ByteBuffer dst, long position) throws IOException {
                            if (position > 0) {
                                throw new IOException("The specified network name is no longer available");
                            }
                            return super.read(dst, position);
                        }
                    };
            expectStopped(fs, ErrorCode.NETWORK_UNAVAILABLE, "b-content.bin");
            storage.opened = (path, channel) -> channel;

            storage.beforeOpen = path -> {
                if (path.toString().equals(unreadable.toString())) {
                    throw new AccessDeniedException(path.toString());
                }
            };
            expectStopped(fs, ErrorCode.PERMISSION_DENIED, "b-content.bin");

            // A folder's record that storage refuses to read: the folder may be perfectly fine.
            String record = node(fs, "g-folder").resolve("dir.c9r").toString();
            storage.beforeOpen = path -> {
                if (path.toString().equals(record)) {
                    throw new AccessDeniedException(path.toString());
                }
            };
            expectStopped(fs, ErrorCode.PERMISSION_DENIED, "g-folder");
        }
    }

    private void expectStopped(CryptoFileSystem fs, ErrorCode code, String path) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        WorkerException e = assertThrows(WorkerException.class, () -> ops(out, true).listTree(fs.getPath("/"), true, vault));
        assertEquals(code, e.code(), e.getMessage());
        assertEquals(path, e.path());
        assertTrue(entries(out).stream().noneMatch(entry -> path.equals(entry.get("path"))));
    }
}
