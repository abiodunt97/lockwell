package dev.lockwell.worker;

import org.cryptomator.integrations.mount.Mount;
import org.cryptomator.integrations.mount.Mountpoint;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * {@code importFile} and {@code exportFile} (protocol sections 4.14 and 4.15) on a real vault,
 * in-process: one regular file in and out, never following a link, never overwriting, one entry
 * with the hash of the bytes actually copied, and the documented error code for every refusal.
 */
class FileOpsTest {

    private static final char[] PASSWORD = "file ops test password".toCharArray();
    private static final HexFormat HEX = HexFormat.of();
    private static final FileTime SOURCE_TIME = FileTime.from(Instant.parse("2021-03-04T05:06:07.123Z"));

    @TempDir
    Path tmp;

    private VaultOps.Opened opened;
    private Session session;
    private ByteArrayOutputStream out;
    private AtomicBoolean cancelled;

    @BeforeEach
    void openVault() throws WorkerException {
        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path vault = tmp.resolve("vault");
        vaults.initialize(vault, PASSWORD.clone());
        opened = vaults.authenticate(vault, PASSWORD.clone());
        session = new Session("0123456789abcdef0123456789abcdef", opened.fs(), vault, opened.vaultId());
    }

    @AfterEach
    void closeVault() throws IOException {
        opened.fs().close();
    }

    private OpContext ctx() {
        out = new ByteArrayOutputStream();
        cancelled = new AtomicBoolean();
        return new OpContext(5, cancelled, new Protocol(out));
    }

    private List<Map<String, Object>> entries() {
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

    private static ErrorCode code(Executable call) {
        return assertThrows(WorkerException.class, call).code();
    }

    private static byte[] bytes(int length, long seed) {
        byte[] data = new byte[length];
        new Random(seed).nextBytes(data);
        return data;
    }

    private static String sha256(byte[] data) throws Exception {
        return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private Path vaultPath(String rel) {
        return opened.fs().getPath("/" + rel);
    }

    private Path source(String name, byte[] data) throws IOException {
        Path file = tmp.resolve(name);
        Files.write(file, data);
        Files.setLastModifiedTime(file, SOURCE_TIME);
        return file;
    }

    /** A directory link: a junction on Windows (no administrator rights needed), a symbolic link elsewhere. */
    private Path dirLink(Path link, Path target) throws Exception {
        if (MountProviders.Os.current() == MountProviders.Os.WINDOWS) {
            Process mklink = new ProcessBuilder("cmd", "/c", "mklink", "/J", link.toString(), target.toString())
                    .redirectErrorStream(true).start();
            mklink.getInputStream().readAllBytes();
            assertTrue(mklink.waitFor(30, TimeUnit.SECONDS));
            assumeTrue(mklink.exitValue() == 0, "mklink /J failed");
        } else {
            Files.createSymbolicLink(link, target);
        }
        return link;
    }

    /** A stand-in for a live mount. Only {@code isMounted()} is looked at. */
    private static final class StandInMount implements Mount {
        @Override
        public Mountpoint getMountpoint() {
            return Mountpoint.forPath(Path.of("unused"));
        }

        @Override
        public void unmount() {
        }

        @Override
        public void close() {
        }
    }

    // ------------------------------------------------------------------ importFile

    @Test
    void importCopiesOneFileWithItsHashTimeAndMissingFolders() throws Exception {
        byte[] data = bytes(3 * TreeOps.BUFFER_BYTES + 17, 1);
        Path file = source("Passport scan.pdf", data);
        Map<String, Object> totals = FileOps.importFile(session, file.toString(), "content/Passport scan.pdf", ctx());

        assertEquals(Map.of("files", 1L, "dirs", 0L, "bytes", (long) data.length), totals);
        List<Map<String, Object>> entries = entries();
        assertEquals(1, entries.size(), "exactly one entry, the created folder isn't reported");
        Map<String, Object> entry = entries.getFirst();
        assertEquals("content/Passport scan.pdf", entry.get("path"));
        assertEquals("file", entry.get("kind"));
        assertEquals((long) data.length, entry.get("size"));
        assertEquals(SOURCE_TIME.toMillis(), entry.get("mtimeMs"));
        assertEquals(sha256(data), entry.get("sha256"));

        Path stored = vaultPath("content/Passport scan.pdf");
        assertArrayEquals(data, Files.readAllBytes(stored));
        assertEquals(SOURCE_TIME.toMillis(), Files.getLastModifiedTime(stored).toMillis());
        assertTrue(Files.isDirectory(vaultPath("content"), LinkOption.NOFOLLOW_LINKS));
        assertArrayEquals(data, Files.readAllBytes(file), "the source is never changed");

        // An empty file and an extensionless name work too, and an existing folder is reused.
        Path empty = source("README", new byte[0]);
        FileOps.importFile(session, empty.toString(), "content/README", ctx());
        assertEquals(sha256(new byte[0]), entries().getFirst().get("sha256"));
        assertEquals(0, Files.size(vaultPath("content/README")));
    }

    @Test
    void importNeverOverwrites() throws Exception {
        Path first = source("a.txt", "first".getBytes(StandardCharsets.UTF_8));
        Path second = source("b.txt", "second".getBytes(StandardCharsets.UTF_8));
        FileOps.importFile(session, first.toString(), "content/a.txt", ctx());
        assertEquals(ErrorCode.DESTINATION_EXISTS, code(() -> FileOps.importFile(session, second.toString(), "content/a.txt", ctx())));
        assertTrue(entries().isEmpty());
        assertEquals("first", Files.readString(vaultPath("content/a.txt")));
        // A folder at destPath is an existing item as well.
        Files.createDirectory(vaultPath("content/folder"));
        assertEquals(ErrorCode.DESTINATION_EXISTS, code(() -> FileOps.importFile(session, second.toString(), "content/folder", ctx())));
    }

    @Test
    void importChecksTheSource() throws Exception {
        Path folder = Files.createDirectory(tmp.resolve("folder"));
        Path file = source("x.txt", "x".getBytes(StandardCharsets.UTF_8));
        assertEquals(ErrorCode.INVALID_SELECTION, code(() -> FileOps.importFile(session, tmp.resolve("missing.txt").toString(), "content/x", ctx())));
        assertEquals(ErrorCode.INVALID_SELECTION, code(() -> FileOps.importFile(session, folder.toString(), "content/x", ctx())));
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> FileOps.importFile(session, "relative.txt", "content/x", ctx())));
        String dotted = tmp + java.io.File.separator + "folder" + java.io.File.separator + ".." + java.io.File.separator + "x.txt";
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> FileOps.importFile(session, dotted, "content/x", ctx())));
        // A junction (Windows) or symbolic link is refused before it's looked at as a folder.
        Path link = dirLink(tmp.resolve("link"), folder);
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> FileOps.importFile(session, link.toString(), "content/x", ctx())));
        assertFalse(Files.exists(vaultPath("content")), "a refused import creates nothing in the vault");
        Files.delete(link);
        FileOps.importFile(session, file.toString(), "content/x", ctx());
    }

    @Test
    void importChecksDestPath() throws Exception {
        Path file = source("x.txt", "x".getBytes(StandardCharsets.UTF_8));
        for (String bad : new String[]{"", "/content/x", "content/", "content//x", "./x", "content/../x", "..",
                "content/a:b", "content/con.txt", "content/trailing.", "content/trailing ", "content/a\\b",
                "content/tab\tname", "content/café", "content/\ud800"}) {
            assertEquals(ErrorCode.PATH_UNSAFE, code(() -> FileOps.importFile(session, file.toString(), bad, ctx())), bad);
        }
        assertFalse(Files.exists(vaultPath("content")));
        // A folder on the way that is a file, or a link in the vault.
        FileOps.importFile(session, file.toString(), "regular", ctx());
        assertEquals(ErrorCode.INVALID_SELECTION, code(() -> FileOps.importFile(session, file.toString(), "regular/x", ctx())));
        Files.createDirectory(vaultPath("real"));
        Files.createSymbolicLink(vaultPath("link"), opened.fs().getPath("real"));
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> FileOps.importFile(session, file.toString(), "link/x", ctx())));
        try (Stream<Path> listed = Files.list(vaultPath("real"))) {
            assertEquals(0, listed.count(), "nothing reached the link target");
        }
    }

    @Test
    void importIsRefusedWhileMountedAndWhenCancelled() throws Exception {
        Path file = source("x.txt", "x".getBytes(StandardCharsets.UTF_8));
        session.mount = new StandInMount();
        assertEquals(ErrorCode.ITEM_BUSY, code(() -> FileOps.importFile(session, file.toString(), "content/x", ctx())));
        session.mount = null;
        OpContext ctx = ctx();
        cancelled.set(true);
        assertEquals(ErrorCode.CANCELLED, assertThrows(WorkerException.class,
                () -> FileOps.importFile(session, file.toString(), "content/x", ctx)).code());
        assertFalse(Files.exists(vaultPath("content")), "a cancelled import creates nothing");
    }

    // ------------------------------------------------------------------ exportFile

    @Test
    void exportWritesANewFileWithItsHashAndTime() throws Exception {
        byte[] data = bytes(TreeOps.BUFFER_BYTES + 5, 2);
        Path file = source("Passport.pdf", data);
        FileOps.importFile(session, file.toString(), "content/Passport.pdf", ctx());
        Path dest = tmp.resolve("restored").resolve("Passport.pdf");
        Files.createDirectory(dest.getParent());

        Map<String, Object> totals = FileOps.exportFile(session, "content/Passport.pdf", dest.toString(), ctx());
        assertEquals(Map.of("files", 1L, "dirs", 0L, "bytes", (long) data.length), totals);
        Map<String, Object> entry = entries().getFirst();
        assertEquals("content/Passport.pdf", entry.get("path"));
        assertEquals(sha256(data), entry.get("sha256"));
        assertEquals(SOURCE_TIME.toMillis(), entry.get("mtimeMs"));
        assertArrayEquals(data, Files.readAllBytes(dest));
        assertEquals(SOURCE_TIME.toMillis(), Files.getLastModifiedTime(dest).toMillis());
    }

    @Test
    void exportNeverOverwritesAndChecksBothSides() throws Exception {
        Path file = source("a.txt", "vault copy".getBytes(StandardCharsets.UTF_8));
        FileOps.importFile(session, file.toString(), "content/a.txt", ctx());
        Files.createDirectory(vaultPath("content/folder"));
        Path existing = Files.writeString(tmp.resolve("existing.txt"), "keep me");

        assertEquals(ErrorCode.DESTINATION_EXISTS, code(() -> FileOps.exportFile(session, "content/a.txt", existing.toString(), ctx())));
        assertEquals("keep me", Files.readString(existing));
        assertEquals(ErrorCode.INVALID_SELECTION,
                code(() -> FileOps.exportFile(session, "content/a.txt", tmp.resolve("no").resolve("a.txt").toString(), ctx())));
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> FileOps.exportFile(session, "content/a.txt", "relative.txt", ctx())));
        Path out = tmp.resolve("out.txt");
        assertEquals(ErrorCode.PAYLOAD_MISSING, code(() -> FileOps.exportFile(session, "content/missing.txt", out.toString(), ctx())));
        assertEquals(ErrorCode.PAYLOAD_MISSING, code(() -> FileOps.exportFile(session, "nowhere/a.txt", out.toString(), ctx())));
        assertEquals(ErrorCode.INVALID_SELECTION, code(() -> FileOps.exportFile(session, "content/folder", out.toString(), ctx())));
        assertEquals(ErrorCode.INVALID_SELECTION, code(() -> FileOps.exportFile(session, "content/a.txt/x", out.toString(), ctx())));
        for (String bad : new String[]{"", "/content/a.txt", "content/../a.txt", "content//a.txt", "content/a.txt/"}) {
            assertEquals(ErrorCode.PATH_UNSAFE, code(() -> FileOps.exportFile(session, bad, out.toString(), ctx())), bad);
        }
        // A link in the vault, as the file itself or as a folder on the way, is never followed.
        Files.createSymbolicLink(vaultPath("content/link.txt"), opened.fs().getPath("a.txt"));
        Files.createSymbolicLink(vaultPath("dirlink"), opened.fs().getPath("content"));
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> FileOps.exportFile(session, "content/link.txt", out.toString(), ctx())));
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> FileOps.exportFile(session, "dirlink/a.txt", out.toString(), ctx())));
        assertFalse(Files.exists(out), "no refusal creates the destination");
        assertTrue(entries().isEmpty());
        FileOps.exportFile(session, "content/a.txt", out.toString(), ctx());
        assertEquals("vault copy", Files.readString(out));
    }
}
