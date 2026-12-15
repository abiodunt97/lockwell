package dev.lockwell.worker;

import org.cryptomator.cryptolib.api.CryptorProvider;
import org.cryptomator.cryptolib.api.Masterkey;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code auditVault} (protocol section 4.18): damage that cryptofs hides from every listing must
 * show up as hidden items, and an undamaged vault must show none.
 */
class VaultAuditTest {

    private static final char[] PASSWORD = "audit test password".toCharArray();

    @TempDir
    Path tmp;
    private final VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
    private Path vaultDir;
    private Session session;

    @BeforeEach
    void createVault() throws Exception {
        vaultDir = tmp.resolve("vault");
        vaults.initialize(vaultDir, PASSWORD.clone());
        open();
        Path root = session.fs.getPath("/");
        Files.createDirectories(root.resolve("folder").resolve("inner"));
        Files.writeString(root.resolve("top.txt"), "synthetic");
        Files.writeString(root.resolve("folder").resolve("a.txt"), "synthetic a");
        Files.writeString(root.resolve("folder").resolve("inner").resolve("b.txt"), "synthetic b");
        // Long enough to be stored under a shortened .c9s name.
        Files.writeString(root.resolve("folder").resolve("n".repeat(200) + ".txt"), "synthetic long");
        reopen();
    }

    @AfterEach
    void close() throws IOException {
        if (session != null) {
            session.fs.close();
        }
    }

    private void open() throws WorkerException {
        VaultOps.Opened opened = vaults.authenticate(vaultDir, PASSWORD.clone());
        session = new Session("0".repeat(32), vaultDir, opened);
    }

    private void reopen() throws Exception {
        session.fs.close();
        open();
    }

    private Map<String, Object> audit() throws WorkerException {
        OpContext ctx = new OpContext(3, new AtomicBoolean(), new Protocol(new ByteArrayOutputStream()));
        return new VaultAudit(ctx).audit(session);
    }

    private static long hidden(Map<String, Object> result) {
        return ((Number) result.get("hiddenItems")).longValue();
    }

    /** Every content folder of the vault's storage. */
    private List<Path> contentFolders() throws IOException {
        List<Path> out = new ArrayList<>();
        try (Stream<Path> level1 = Files.list(vaultDir.resolve("d"))) {
            for (Path a : level1.toList()) {
                try (Stream<Path> level2 = Files.list(a)) {
                    out.addAll(level2.toList());
                }
            }
        }
        return out;
    }

    /** The stored node of a folder: a {@code .c9r} directory that holds {@code dir.c9r}. */
    private Path someFolderNode() throws IOException {
        for (Path content : contentFolders()) {
            try (Stream<Path> nodes = Files.list(content)) {
                for (Path node : nodes.toList()) {
                    if (Files.isRegularFile(node.resolve("dir.c9r"))) {
                        return node;
                    }
                }
            }
        }
        throw new AssertionError("no folder node");
    }

    @Test
    void anUndamagedVaultHasNoHiddenItems() throws Exception {
        Map<String, Object> result = audit();
        assertEquals(0, hidden(result), result.toString());
        // top.txt, folder, folder/a.txt, folder/inner, folder/inner/b.txt, the long name.
        assertEquals(6L, ((Number) result.get("listedItems")).longValue());
        assertEquals(6L, ((Number) result.get("storedItems")).longValue());
    }

    @Test
    void aNameThatDoesNotDecryptIsHidden() throws Exception {
        Path content = contentFolders().getFirst();
        Files.writeString(content.resolve("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==.c9r"), "not a real node");
        reopen();
        assertTrue(hidden(audit()) > 0);
    }

    @Test
    void anEmptyFolderRecordHidesTheFolderAndEverythingInIt() throws Exception {
        Files.write(someFolderNode().resolve("dir.c9r"), new byte[0]);
        reopen();
        assertTrue(hidden(audit()) > 0);
    }

    @Test
    void aMissingLongNameRecordIsHidden() throws Exception {
        boolean removed = false;
        for (Path content : contentFolders()) {
            try (Stream<Path> nodes = Files.list(content)) {
                for (Path node : nodes.toList()) {
                    if (node.getFileName().toString().endsWith(".c9s")) {
                        Files.delete(node.resolve("name.c9s"));
                        removed = true;
                    }
                }
            }
        }
        assertTrue(removed, "the vault has a shortened name");
        reopen();
        assertTrue(hidden(audit()) > 0);
    }

    @Test
    void aContentFolderNothingPointsToIsHidden() throws Exception {
        Path orphan = vaultDir.resolve("d").resolve("ZZ").resolve("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ");
        Files.createDirectories(orphan);
        reopen();
        assertTrue(hidden(audit()) > 0);
    }

    /** The encrypted file of {@code name} in the vault's root. */
    private Path stored(String name) throws IOException {
        Path file = session.fs.getCiphertextPath(session.fs.getPath("/").resolve(name));
        assertTrue(Files.isRegularFile(file));
        return file;
    }

    private static void cutTo(Path file, long size) throws IOException {
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.WRITE)) {
            ch.truncate(size);
        }
    }

    /**
     * cryptofs lists a file whose stored size can't exist as an empty one, so a listing alone
     * never shows that its content is gone.
     */
    @Test
    void aFileCutShortWhereNoneCanEndIsHidden() throws Exception {
        Path root = session.fs.getPath("/");
        Files.write(root.resolve("cut.bin"), new byte[100_000]);
        Files.write(root.resolve("c".repeat(200)), new byte[100_000]);
        long header = session.sizes.header();
        long chunk = session.sizes.ciphertextChunk();
        assertEquals(68, header);
        assertEquals(32 * 1024 + 28, chunk);
        for (String name : List.of("cut.bin", "c".repeat(200))) {
            Path file = stored(name);
            byte[] whole = Files.readAllBytes(file);
            for (long size : new long[] {2 * chunk + header + 28, 2 * chunk + header + 1, header + 28, header + 1, header - 1, 1, 0}) {
                cutTo(file, size);
                reopen();
                assertEquals(1, hidden(audit()), size + " bytes of " + name.charAt(0));
            }
            Files.write(file, whole);
            // A cut inside the content is for the hashes to find: this size can exist.
            cutTo(file, 2 * chunk + header + 29);
            reopen();
            assertEquals(0, hidden(audit()));
        }
    }

    /** Every size that cryptofs writes passes, an empty file included, whatever way the file got that size. */
    @Test
    void everySizeCryptofsWritesIsPossible() throws Exception {
        Path root = session.fs.getPath("/");
        int block = session.sizes.cleartextChunk();
        assertEquals(32 * 1024, block);
        for (int size : new int[] {0, 1, 2, 27, 28, 29, block - 1, block, block + 1, block + 28, 2 * block - 1, 2 * block, 2 * block + 1, 100_000}) {
            Path file = root.resolve("written-" + size);
            Files.write(file, new byte[size]);
            checkStored(file, size);

            Path truncated = root.resolve("truncated-" + size);
            Files.write(truncated, new byte[120_000]);
            try (FileChannel ch = FileChannel.open(truncated, StandardOpenOption.WRITE)) {
                ch.truncate(size);
            }
            checkStored(truncated, size);

            Path grown = root.resolve("grown-" + size);
            try (FileChannel ch = FileChannel.open(grown, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                ch.write(ByteBuffer.allocate(0));
                ch.force(true);
                if (size > 0) {
                    ch.write(ByteBuffer.allocate(1), size - 1);
                }
            }
            checkStored(grown, size);
        }
        Files.createFile(root.resolve("created"));
        checkStored(root.resolve("created"), 0);
        try (FileChannel ch = FileChannel.open(root.resolve("written-100000"), StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            assertEquals(0, ch.size());
        }
        checkStored(root.resolve("written-100000"), 0);
        reopen();
        Map<String, Object> result = audit();
        assertEquals(0, hidden(result), result.toString());
    }

    private void checkStored(Path file, long size) throws IOException {
        assertEquals(size, Files.size(file), file.toString());
        long stored = Files.size(session.fs.getCiphertextPath(file));
        assertTrue(session.sizes.possible(stored), file + " is stored as " + stored + " bytes");
        if (size == 0) {
            assertEquals(session.sizes.header(), stored, file + " is the header alone");
        }
    }

    /** Vaults of older Cryptomator versions use the other cipher combination, with its own sizes. */
    @Test
    void theSizesFollowTheCipherCombination() {
        SecureRandom random = new SecureRandom();
        try (Masterkey key = Masterkey.generate(random)) {
            StoredSizes old = StoredSizes.of(CryptorProvider.Scheme.SIV_CTRMAC, key, random);
            assertEquals(new StoredSizes(88, 32 * 1024, 32 * 1024 + 48), old);
            assertTrue(old.possible(88));
            assertFalse(old.possible(88 + 48));
            assertTrue(old.possible(88 + 49));
            assertFalse(old.possible(68));
        }
    }

    /**
     * A long audit is never silent: the client takes 5 minutes without a line for storage that
     * stopped. Every item and folder that either walk looks at counts, also a row of empty folders.
     */
    @Test
    void theAuditReportsProgress() throws Exception {
        for (int i = 0; i < 20; i++) {
            Files.createDirectory(session.fs.getPath("/").resolve("empty" + i));
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        AtomicLong clock = new AtomicLong();
        OpContext ctx = new OpContext(3, new AtomicBoolean(), new Protocol(out),
                () -> clock.addAndGet(OpContext.PROGRESS_INTERVAL_NANOS));
        Map<String, Object> result = new VaultAudit(ctx).audit(session);
        List<Map<String, Object>> events = new ArrayList<>();
        for (String line : out.toString(StandardCharsets.UTF_8).split("\n")) {
            events.add(TestJson.object(line));
        }
        // 26 items and 23 folders, looked at by both walks.
        assertEquals(26L, ((Number) result.get("listedItems")).longValue());
        assertEquals(2 * (26 + 23), events.size());
        long last = 0;
        for (Map<String, Object> event : events) {
            assertEquals("progress", event.get("event"));
            assertEquals(++last, ((Number) event.get("filesDone")).longValue());
            assertEquals(0L, event.get("bytesDone"));
            assertEquals(0L, event.get("filesTotal"));
            assertEquals(0L, event.get("bytesTotal"));
        }
    }

    @Test
    void namesThatAreNotVaultItemsAreIgnored() throws Exception {
        Path content = contentFolders().getFirst();
        Files.writeString(content.resolve("desktop.ini"), "[.ShellClassInfo]", StandardCharsets.US_ASCII);
        Files.writeString(vaultDir.resolve("d").resolve(".DS_Store"), "x");
        reopen();
        assertEquals(0, hidden(audit()));
    }

    /**
     * macOS writes an AppleDouble file next to every item it touches on exFAT, FAT and SMB shares
     * without stream support. cryptofs never lists a name that starts with a dot, so the audit
     * doesn't count one either.
     */
    @Test
    void appleDoubleFilesInTheStorageAreIgnored() throws Exception {
        for (Path content : contentFolders()) {
            try (Stream<Path> nodes = Files.list(content)) {
                for (Path node : nodes.toList()) {
                    String name = node.getFileName().toString();
                    if (name.endsWith(".c9r") || name.endsWith(".c9s")) {
                        Files.write(content.resolve("._" + name), new byte[] {0, 5, 22, 7});
                    }
                }
            }
            Files.write(content.resolve("._dirid.c9r"), new byte[] {0, 5, 22, 7});
        }
        reopen();
        Map<String, Object> result = audit();
        assertEquals(0, hidden(result), result.toString());
        assertEquals(6L, ((Number) result.get("storedItems")).longValue());
    }

    @Test
    void aMountedHandleIsBusy() {
        session.mount = new org.cryptomator.integrations.mount.Mount() {
            @Override
            public org.cryptomator.integrations.mount.Mountpoint getMountpoint() {
                return org.cryptomator.integrations.mount.Mountpoint.forPath(Path.of("unused"));
            }

            @Override
            public void unmount() {
            }

            @Override
            public void close() {
            }
        };
        try {
            WorkerException e = org.junit.jupiter.api.Assertions.assertThrows(WorkerException.class, this::audit);
            assertEquals(ErrorCode.ITEM_BUSY, e.code());
        } finally {
            session.mount = null;
        }
        assertFalse(session.isMounted());
    }
}
