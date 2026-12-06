package dev.lockwell.worker;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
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
        session = new Session("0".repeat(32), opened.fs(), vaultDir, opened.vaultId());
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
