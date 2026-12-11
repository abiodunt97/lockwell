package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessMode;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileAttributeView;
import java.nio.file.spi.FileSystemProvider;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * New names on a mount are checked in the counting view itself, so every mount provider gets
 * the same rule, WinFsp included (protocol section 4.11): names remove protection can't restore
 * are refused when they're made, names already in the vault keep working.
 */
class NameGuardTest {

    private static final char[] PASSWORD = "name guard password".toCharArray();

    @TempDir
    Path tmp;

    private CryptoFileSystem vault;
    private CountingFileSystem view;
    private Path root;

    @BeforeEach
    void openVault() throws Exception {
        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path dir = tmp.resolve("vault");
        vaults.initialize(dir, PASSWORD.clone());
        vault = vaults.authenticate(dir, PASSWORD.clone()).fs();
        view = new CountingFileSystem(vault);
        root = view.getPath("/");
    }

    @AfterEach
    void closeVault() throws Exception {
        vault.close();
    }

    private List<String> names(Path dir) throws Exception {
        try (Stream<Path> listed = Files.list(vault.getPath(dir.toString()))) {
            return listed.map(p -> p.getFileName().toString()).sorted().toList();
        }
    }

    @Test
    void namesThatArentPortableOrAreReservedCantBeMade() throws Exception {
        Files.writeString(root.resolve("ok.txt"), "fine");
        for (String bad : List.of("Meeting 12:08.txt", "aux.c", "COM1", "trailing.", "trailing ", "a?b", ".lockwell-data",
                "x.lockwell-retired-y")) {
            Path target = root.resolve(bad);
            assertThrows(NameGuard.NameRefusedException.class, () -> Files.createFile(target), bad);
            assertThrows(NameGuard.NameRefusedException.class, () -> Files.createDirectory(target), bad);
            assertThrows(NameGuard.NameRefusedException.class, () -> Files.writeString(target, "x"), bad);
            assertThrows(NameGuard.NameRefusedException.class,
                    () -> FileChannel.open(target, StandardOpenOption.CREATE, StandardOpenOption.WRITE).close(), bad);
            assertThrows(NameGuard.NameRefusedException.class, () -> Files.move(root.resolve("ok.txt"), target), bad);
            assertThrows(NameGuard.NameRefusedException.class, () -> Files.copy(root.resolve("ok.txt"), target), bad);
        }
        assertEquals(List.of("ok.txt"), names(root));
        assertEquals(0, view.handles().count(), "a refused open gives its count back");
    }

    @Test
    void twinsInLetterCaseOrCaseFoldingCantBeMade() throws Exception {
        Files.createDirectory(root.resolve("docs"));
        Files.writeString(root.resolve("docs/Report.txt"), "report");
        Files.writeString(root.resolve("docs/STRASSE"), "street");
        Files.writeString(root.resolve("other.txt"), "other");
        assertThrows(FileAlreadyExistsException.class, () -> Files.createFile(root.resolve("docs/report.txt")));
        assertThrows(FileAlreadyExistsException.class, () -> Files.createDirectory(root.resolve("docs/REPORT.TXT")));
        assertThrows(FileAlreadyExistsException.class, () -> Files.move(root.resolve("other.txt"), root.resolve("docs/rEPORT.txt")));
        assertThrows(FileAlreadyExistsException.class, () -> Files.writeString(root.resolve("docs/Straße"), "x"));
        assertThrows(FileAlreadyExistsException.class, () -> Files.createDirectory(root.resolve("DOCS")));
        assertEquals(List.of("Report.txt", "STRASSE"), names(root.resolve("docs")));

        // The same name in another folder is fine, and so is a case-only rename of the item itself.
        Files.createFile(root.resolve("report.txt"));
        Files.move(root.resolve("docs/Report.txt"), root.resolve("docs/REPORT.txt"));
        assertEquals(List.of("REPORT.txt", "STRASSE"), names(root.resolve("docs")));
        // The guard follows the rename: the old name is free, its twins are still taken.
        Files.createFile(root.resolve("docs/Report-2.txt"));
        assertThrows(FileAlreadyExistsException.class, () -> Files.createFile(root.resolve("docs/Report.txt")));
        // Replacing an item by its exact name isn't a new name.
        Files.move(root.resolve("other.txt"), root.resolve("docs/REPORT.txt"), StandardCopyOption.REPLACE_EXISTING);
        assertEquals("other", Files.readString(root.resolve("docs/REPORT.txt")));
    }

    @Test
    void namesAlreadyInTheVaultKeepWorking() throws Exception {
        // Made by another client, or before names were checked.
        Files.writeString(vault.getPath("/old:name.txt"), "old");
        Files.writeString(vault.getPath("/Twin.txt"), "1");
        Files.writeString(vault.getPath("/twin.txt"), "2");
        Path old = root.resolve("old:name.txt");
        try (OutputStream out = Files.newOutputStream(old)) {
            out.write("changed".getBytes());
        }
        assertEquals("changed", Files.readString(old));
        Files.move(old, root.resolve("old-name.txt"));
        Files.move(root.resolve("twin.txt"), root.resolve("twin-2.txt"));
        Files.delete(root.resolve("Twin.txt"));
        Files.createFile(root.resolve("TWIN.txt"));
        assertEquals(List.of("TWIN.txt", "old-name.txt", "twin-2.txt"), names(root));
    }

    /** A twin that went away behind the guard's back doesn't keep refusing. */
    @Test
    void aTwinThatWentAwayIsLookedUpAgain() throws Exception {
        Files.createFile(root.resolve("a.txt"));
        assertThrows(FileAlreadyExistsException.class, () -> Files.createFile(root.resolve("A.txt")));
        Files.delete(vault.getPath("/a.txt"));
        Files.createFile(root.resolve("A.txt"));
        assertEquals(List.of("A.txt"), names(root));
    }

    /** A folder that's renamed or deleted is listed again under its new name, never remembered under the old one. */
    @Test
    void foldersMovedOrDeletedAreForgotten() throws Exception {
        Files.createDirectories(root.resolve("a/b"));
        Files.createFile(root.resolve("a/b/x.txt"));
        Files.move(root.resolve("a"), root.resolve("c"));
        Files.createDirectory(root.resolve("a"));
        Files.createDirectory(root.resolve("a/b"));
        Files.createFile(root.resolve("a/b/X.txt"));
        assertThrows(FileAlreadyExistsException.class, () -> Files.createFile(root.resolve("c/b/X.TXT")));
        Files.delete(root.resolve("a/b/X.txt"));
        Files.delete(root.resolve("a/b"));
        Files.createDirectory(root.resolve("a/b"));
        Files.createFile(root.resolve("a/b/x.TXT"));
        assertTrue(view.handles().count() == 0);
    }

    /** 2 programs making twins at the same moment: only 1 gets its name. */
    @Test
    void twinsMadeAtTheSameMomentAreRefusedToo() throws Exception {
        Files.createDirectory(root.resolve("race"));
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Callable<Boolean>> makers = Stream.of("same.txt", "SAME.txt", "Same.txt", "same.TXT", "sAme.txt", "saMe.txt",
                    "samE.txt", "SAME.TXT").<Callable<Boolean>>map(name -> () -> {
                try {
                    Files.createFile(root.resolve("race").resolve(name));
                    return true;
                } catch (FileAlreadyExistsException e) {
                    return false;
                }
            }).toList();
            int made = 0;
            for (Future<Boolean> result : pool.invokeAll(makers)) {
                made += result.get() ? 1 : 0;
            }
            assertEquals(1, made);
            assertEquals(1, names(root.resolve("race")).size());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void aReadOnlyViewRefusesBeforeTheNameIsChecked() throws Exception {
        CountingFileSystem readOnly = new CountingFileSystem(vault, null, true);
        assertThrows(java.nio.file.AccessDeniedException.class, () -> Files.createFile(readOnly.getPath("/a:b")));
        assertFalse(Files.exists(vault.getPath("/a:b")));
    }

    /** The table of hashes behaves like a map of counts, through growth and backward shifts. */
    @Test
    void hashCountsMatchAPlainMap() {
        NameGuard.HashCounts table = new NameGuard.HashCounts();
        Map<Long, Integer> model = new HashMap<>();
        Random random = new Random(20261209);
        // Few distinct hashes with clustered low bits, so slots collide and chains wrap around.
        long[] hashes = new long[3000];
        for (int i = 0; i < hashes.length; i++) {
            hashes[i] = (random.nextLong() & ~0xFFFFL) | (random.nextInt(4) << 8);
        }
        for (int step = 0; step < 200_000; step++) {
            long hash = hashes[random.nextInt(hashes.length)];
            if (random.nextInt(3) == 0) {
                table.remove(hash);
                model.computeIfPresent(hash, (k, v) -> v == 1 ? null : v - 1);
            } else {
                table.add(hash);
                model.merge(hash, 1, Integer::sum);
            }
            if (step % 997 == 0) {
                for (long h : hashes) {
                    assertEquals(model.getOrDefault(h, 0).intValue(), table.count(h), "step " + step);
                }
                assertEquals(model.size(), table.size());
            }
        }
        // A count that reached 255 stays: it can't be told apart from more any longer.
        NameGuard.HashCounts full = new NameGuard.HashCounts();
        for (int i = 0; i < 300; i++) {
            full.add(42L << 8);
        }
        full.remove(42L << 8);
        assertEquals(255, full.count(42L << 8));
    }

    /** A folder with more names than are kept isn't checked, and isn't listed again for every new name. */
    @Test
    void aFolderWithTooManyNamesIsntCheckedOrListedAgain() throws Exception {
        Path big = Files.createDirectory(vault.getPath("/big"));
        for (int i = 0; i < 30; i++) {
            Files.createFile(big.resolve("name " + i));
        }
        Path small = Files.createDirectory(vault.getPath("/small"));
        Files.createFile(small.resolve("Twin"));
        CountingProvider counting = new CountingProvider(vault.provider());
        NameGuard guard = new NameGuard(counting, 20);
        guard.check(big.resolve("NAME 1"), null);
        guard.check(big.resolve("another"), null);
        guard.check(big.resolve("Name 2"), null);
        assertEquals(1, counting.listings(big), "listed once");
        assertThrows(FileAlreadyExistsException.class, () -> guard.check(small.resolve("twin"), null));
        assertThrows(NameGuard.NameRefusedException.class, () -> guard.check(big.resolve("a:b"), null),
                "the name rule still applies");
        assertTrue(guard.keptNames() <= 20, "at most the limit: " + guard.keptNames());
        // Below the limit the same folder is checked.
        assertThrows(FileAlreadyExistsException.class, () -> new NameGuard(counting).check(big.resolve("NAME 1"), null));
    }

    /** What's kept follows each change: names counted, a deleted name gone, a moved folder forgotten. */
    @Test
    void whatsKeptFollowsTheChanges() throws Exception {
        Files.createDirectory(root.resolve("a"));
        NameGuard guard = guardOf(view);
        long start = guard.keptNames();
        for (String name : List.of("x.txt", "y.txt", "Straße")) {
            Files.createFile(root.resolve("a").resolve(name));
        }
        assertEquals(start + 3, guard.keptNames(), "a/ is listed when the first name is made, then each new name is kept");
        Files.delete(root.resolve("a/x.txt"));
        assertEquals(start + 2, guard.keptNames());
        Files.createFile(root.resolve("a/X.txt"));
        assertEquals(start + 3, guard.keptNames());
        assertFalse(Files.deleteIfExists(root.resolve("a/missing")));
        assertEquals(start + 3, guard.keptNames(), "nothing deleted, nothing forgotten");
        Files.move(root.resolve("a"), root.resolve("b"));
        assertThrows(FileAlreadyExistsException.class, () -> Files.createFile(root.resolve("b/STRASSE")));
        assertThrows(FileAlreadyExistsException.class, () -> Files.createFile(root.resolve("b/y.TXT")));
        Files.createFile(root.resolve("a"));
    }

    /**
     * Each folder has its own lock: a folder that takes long to list holds up only the changes
     * in it. A mount-wide lock let 1 folder of 700,000 names stall every change on the drive.
     */
    @Test
    void aSlowFolderDoesntHoldUpTheOthers() throws Exception {
        Path slow = Files.createDirectory(vault.getPath("/slow"));
        Path other = Files.createDirectory(vault.getPath("/other"));
        CountingProvider counting = new CountingProvider(vault.provider());
        counting.hold = slow;
        NameGuard guard = new NameGuard(counting);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<?> stuck = pool.submit(() -> {
                guard.check(slow.resolve("new.txt"), null);
                return null;
            });
            assertTrue(counting.listing.await(10, TimeUnit.SECONDS), "the slow folder is being listed");
            Future<?> free = pool.submit(() -> {
                guard.check(other.resolve("new.txt"), null);
                return guard.creating(other.resolve("made.txt"), null, () -> Files.createFile(other.resolve("made.txt")));
            });
            free.get(10, TimeUnit.SECONDS);
            assertFalse(stuck.isDone(), "still listing");
            counting.release.countDown();
            stuck.get(10, TimeUnit.SECONDS);
        } finally {
            counting.release.countDown();
            pool.shutdownNow();
        }
    }

    /** Moves between 2 folders in both directions at once take the 2 locks in one order and never wait for each other. */
    @Test
    void movesBetweenTwoFoldersBothWaysFinish() throws Exception {
        Files.createDirectory(root.resolve("left"));
        Files.createDirectory(root.resolve("right"));
        for (int i = 0; i < 8; i++) {
            Files.createFile(root.resolve("left/l" + i));
            Files.createFile(root.resolve("right/r" + i));
        }
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            List<Future<?>> movers = new java.util.ArrayList<>();
            for (String[] way : new String[][]{{"left", "right", "l"}, {"right", "left", "r"}}) {
                movers.add(pool.submit(() -> {
                    for (int round = 0; round < 4; round++) {
                        for (int i = 0; i < 8; i++) {
                            Files.move(root.resolve(way[0] + "/" + way[2] + i), root.resolve(way[1] + "/" + way[2] + i));
                        }
                        for (int i = 0; i < 8; i++) {
                            Files.move(root.resolve(way[1] + "/" + way[2] + i), root.resolve(way[0] + "/" + way[2] + i));
                        }
                    }
                    return null;
                }));
            }
            for (Future<?> mover : movers) {
                mover.get(60, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(8, names(root.resolve("left")).size());
        assertThrows(FileAlreadyExistsException.class, () -> Files.createFile(root.resolve("left/L3")));
    }

    private static NameGuard guardOf(CountingFileSystem view) throws Exception {
        java.lang.reflect.Field field = CountingFileSystem.class.getDeclaredField("names");
        field.setAccessible(true);
        return (NameGuard) field.get(view);
    }

    /**
     * Another provider, counting the folders it lists. A listing of {@link #hold} waits for
     * {@link #release}.
     */
    private static final class CountingProvider extends FileSystemProvider {
        private final FileSystemProvider inner;
        private final Map<Path, Integer> listings = new java.util.concurrent.ConcurrentHashMap<>();
        volatile Path hold;
        final CountDownLatch listing = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);

        CountingProvider(FileSystemProvider inner) {
            this.inner = inner;
        }

        int listings(Path dir) {
            return listings.getOrDefault(dir, 0);
        }

        @Override
        public DirectoryStream<Path> newDirectoryStream(Path dir, DirectoryStream.Filter<? super Path> filter) throws IOException {
            listings.merge(dir, 1, Integer::sum);
            if (dir.equals(hold)) {
                listing.countDown();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return inner.newDirectoryStream(dir, filter);
        }

        @Override
        public String getScheme() {
            return inner.getScheme();
        }

        @Override
        public FileSystem newFileSystem(URI uri, Map<String, ?> env) throws IOException {
            return inner.newFileSystem(uri, env);
        }

        @Override
        public FileSystem getFileSystem(URI uri) {
            return inner.getFileSystem(uri);
        }

        @Override
        public Path getPath(URI uri) {
            return inner.getPath(uri);
        }

        @Override
        public SeekableByteChannel newByteChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs)
                throws IOException {
            return inner.newByteChannel(path, options, attrs);
        }

        @Override
        public void createDirectory(Path dir, FileAttribute<?>... attrs) throws IOException {
            inner.createDirectory(dir, attrs);
        }

        @Override
        public void delete(Path path) throws IOException {
            inner.delete(path);
        }

        @Override
        public void copy(Path source, Path target, CopyOption... options) throws IOException {
            inner.copy(source, target, options);
        }

        @Override
        public void move(Path source, Path target, CopyOption... options) throws IOException {
            inner.move(source, target, options);
        }

        @Override
        public boolean isSameFile(Path path, Path path2) throws IOException {
            return inner.isSameFile(path, path2);
        }

        @Override
        public boolean isHidden(Path path) throws IOException {
            return inner.isHidden(path);
        }

        @Override
        public FileStore getFileStore(Path path) throws IOException {
            return inner.getFileStore(path);
        }

        @Override
        public void checkAccess(Path path, AccessMode... modes) throws IOException {
            inner.checkAccess(path, modes);
        }

        @Override
        public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
            return inner.getFileAttributeView(path, type, options);
        }

        @Override
        public <A extends BasicFileAttributes> A readAttributes(Path path, Class<A> type, LinkOption... options)
                throws IOException {
            return inner.readAttributes(path, type, options);
        }

        @Override
        public Map<String, Object> readAttributes(Path path, String attributes, LinkOption... options) throws IOException {
            return inner.readAttributes(path, attributes, options);
        }

        @Override
        public void setAttribute(Path path, String attribute, Object value, LinkOption... options) throws IOException {
            inner.setAttribute(path, attribute, value, options);
        }
    }
}
