package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code listTree} on vaults made by other clients (protocol section 4.5). A vault can hold
 * cleartext names that Lockwell never creates, because other clients and other platforms
 * allow more. Every reported path must still follow the path grammar of protocol section 3,
 * which the Rust client enforces: a line that breaks it is a protocol violation there, and the
 * worker gets stopped with an {@code INTERNAL} error instead of a clear answer.
 */
class TreeOpsListTest {

    private static final char[] PASSWORD = "list test password".toCharArray();

    @TempDir
    Path tmp;

    private static List<Map<String, Object>> lines(ByteArrayOutputStream out) {
        List<Map<String, Object>> result = new ArrayList<>();
        for (String line : out.toString(StandardCharsets.UTF_8).split("\n")) {
            if (!line.isEmpty()) {
                result.add(TestJson.object(line));
            }
        }
        return result;
    }

    /** True when {@code path} follows the protocol path grammar as the Rust client checks it. */
    private static boolean followsPathGrammar(String path) {
        if (path.isEmpty()) {
            return false;
        }
        for (String part : path.split("/", -1)) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) {
                return false;
            }
            for (int i = 0; i < part.length(); i++) {
                if (part.charAt(i) < 0x20) {
                    return false;
                }
            }
        }
        return true;
    }

    private VaultOps.Opened newVault() throws WorkerException {
        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path vault = tmp.resolve("vault");
        vaults.initialize(vault, PASSWORD.clone());
        return vaults.authenticate(vault, PASSWORD.clone());
    }

    @Test
    void nameWithAControlCharacterIsPathUnsafeAndNeverReported() throws Exception {
        VaultOps.Opened opened = newVault();
        try (CryptoFileSystem fs = opened.fs()) {
            Files.writeString(fs.getPath("/a-fine.txt"), "fine");
            Files.createDirectory(fs.getPath("/dir"));
            // Linux allows a newline in a name, so a vault made there can hold one.
            Files.writeString(fs.getPath("/dir/line\nbreak.txt"), "odd");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            OpContext ctx = new OpContext(7, new AtomicBoolean(), new Protocol(out));
            WorkerException e = assertThrows(WorkerException.class,
                    () -> new TreeOps(ctx).listTree(fs.getPath("/"), true, tmp));
            assertEquals(ErrorCode.PATH_UNSAFE, e.code());
            assertTrue(!e.getMessage().contains("line") && !e.getMessage().contains("break"), "the message never echoes the name");
            for (Map<String, Object> line : lines(out)) {
                if ("entry".equals(line.get("event"))) {
                    String path = (String) line.get("path");
                    assertTrue(followsPathGrammar(path), "every reported path follows the protocol grammar");
                }
            }
        }
    }

    /**
     * A name remove protection can't restore names its entry in the error ({@code path}, never in
     * the message), so the user knows what to rename: a name that isn't portable, the second of 2
     * names that differ only in letter case or full case folding, and a link.
     */
    @Test
    void exportNamesTheEntryItRefuses() throws Exception {
        Map<String, String> cases = new java.util.LinkedHashMap<>();
        cases.put("Meeting 12:08.txt", "Meeting 12:08.txt");
        cases.put("dir/aux.c", "dir/aux.c");
        cases.put("dir/sub/trailing.", "dir/sub/trailing.");
        cases.put("twins/Report.txt|twins/report.txt", "twins/report.txt");
        cases.put("fold/STRASSE|fold/Straße", "fold/Straße");
        int n = 0;
        for (Map.Entry<String, String> c : cases.entrySet()) {
            Path vault = tmp.resolve("vault" + n);
            VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
            vaults.initialize(vault, PASSWORD.clone());
            try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
                for (String rel : c.getKey().split("\\|")) {
                    Path file = fs.getPath("/" + rel);
                    Files.createDirectories(file.getParent());
                    Files.writeString(file, "made by another client");
                }
                OpContext ctx = new OpContext(9, new AtomicBoolean(), new Protocol(new ByteArrayOutputStream()));
                Path dest = tmp.resolve("restored" + n++);
                Files.createDirectory(dest);
                WorkerException e = assertThrows(WorkerException.class,
                        () -> new TreeOps(ctx).copyTree(fs.getPath("/"), dest, TreeOps.Direction.EXPORT, vault, dest));
                assertEquals(ErrorCode.PATH_UNSAFE, e.code(), c.getKey());
                assertEquals(c.getValue(), e.path(), c.getKey());
                String last = c.getValue().substring(c.getValue().lastIndexOf('/') + 1);
                assertTrue(!e.getMessage().contains(last), "the message never names it: " + e.getMessage());
            }
        }
    }

    @Test
    void anExportedLinkIsNamedToo() throws Exception {
        VaultOps.Opened opened = newVault();
        try (CryptoFileSystem fs = opened.fs()) {
            Files.createDirectory(fs.getPath("/dir"));
            Files.createSymbolicLink(fs.getPath("/dir/link"), fs.getPath("/elsewhere"));
            OpContext ctx = new OpContext(10, new AtomicBoolean(), new Protocol(new ByteArrayOutputStream()));
            Path dest = Files.createDirectory(tmp.resolve("restored"));
            WorkerException e = assertThrows(WorkerException.class,
                    () -> new TreeOps(ctx).copyTree(fs.getPath("/"), dest, TreeOps.Direction.EXPORT, tmp, dest));
            assertEquals(ErrorCode.PATH_UNSAFE, e.code());
            assertEquals("dir/link", e.path());
        }
    }

    /**
     * Any error about 1 entry names it, not only a name that can't be restored: an encrypted file
     * that can't be read (a program made it with mode {@code 0000} before the mount kept
     * permissions usable) stops remove protection with {@code PERMISSION_DENIED}, and the user
     * needs to know which file.
     */
    @Test
    @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)
    void anExportThatCantReadAFileNamesIt() throws Exception {
        VaultOps.Opened opened = newVault();
        try (CryptoFileSystem fs = opened.fs()) {
            Files.createDirectories(fs.getPath("/dir/sub"));
            Files.writeString(fs.getPath("/dir/sub/a.txt"), "readable");
            Files.writeString(fs.getPath("/dir/sub/locked.txt"), "made with mode 0000");
            Path ciphertext = fs.getCiphertextPath(fs.getPath("/dir/sub/locked.txt"));
            Files.setPosixFilePermissions(ciphertext, java.util.Set.of());
            try {
                org.junit.jupiter.api.Assumptions.assumeFalse(Files.isReadable(ciphertext), "root reads every file");
                OpContext ctx = new OpContext(11, new AtomicBoolean(), new Protocol(new ByteArrayOutputStream()));
                Path dest = Files.createDirectory(tmp.resolve("restored"));
                WorkerException e = assertThrows(WorkerException.class,
                        () -> new TreeOps(ctx).copyTree(fs.getPath("/"), dest, TreeOps.Direction.EXPORT, tmp, dest));
                assertEquals(ErrorCode.PERMISSION_DENIED, e.code());
                assertEquals("dir/sub/locked.txt", e.path());
                assertTrue(!e.getMessage().contains("locked"), "the message never names it: " + e.getMessage());
            } finally {
                Files.setPosixFilePermissions(ciphertext, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            }
        }
    }

    /** The error line carries {@code path} only when there is one (protocol section 2). */
    @Test
    void anErrorLineNamesItsEntryApartFromTheMessage() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Protocol protocol = new Protocol(out);
        protocol.error(4, ErrorCode.PATH_UNSAFE, "a name contains a character that isn't allowed on every platform", "a/b:c.txt");
        protocol.error(5, ErrorCode.ITEM_BUSY, "handle is mounted");
        List<Map<String, Object>> lines = lines(out);
        @SuppressWarnings("unchecked")
        Map<String, Object> named = (Map<String, Object>) lines.get(0).get("error");
        assertEquals(Map.of("code", "PATH_UNSAFE", "message", "a name contains a character that isn't allowed on every platform",
                "path", "a/b:c.txt"), named);
        @SuppressWarnings("unchecked")
        Map<String, Object> plain = (Map<String, Object>) lines.get(1).get("error");
        assertEquals(Map.of("code", "ITEM_BUSY", "message", "handle is mounted"), plain);
    }

    @Test
    void delAndC1CharactersAreReported() throws Exception {
        VaultOps.Opened opened = newVault();
        try (CryptoFileSystem fs = opened.fs()) {
            Files.writeString(fs.getPath("/del\u007f.txt"), "del");
            Files.writeString(fs.getPath("/nel\u0085.txt"), "nel");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            OpContext ctx = new OpContext(8, new AtomicBoolean(), new Protocol(out));
            Map<String, Object> totals = new TreeOps(ctx).listTree(fs.getPath("/"), false, tmp);
            assertEquals(2L, totals.get("files"));
            List<String> paths = new ArrayList<>();
            for (Map<String, Object> line : lines(out)) {
                if ("entry".equals(line.get("event"))) {
                    paths.add((String) line.get("path"));
                }
            }
            assertEquals(List.of("del\u007f.txt", "nel\u0085.txt"), paths);
        }
    }
}
