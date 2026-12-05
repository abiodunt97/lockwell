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
