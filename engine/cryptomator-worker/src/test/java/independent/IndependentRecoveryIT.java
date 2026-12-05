package independent;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.cryptomator.cryptofs.CryptoFileSystemProperties;
import org.cryptomator.cryptofs.CryptoFileSystemProvider;
import org.cryptomator.cryptofs.DirStructure;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.api.MasterkeyLoader;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proves that a worker-created vault is a standard vault format 8 vault: it is opened and read
 * back with upstream cryptofs and cryptolib APIs only. This class deliberately uses no
 * Lockwell classes. It drives the worker jar with hand-written JSON lines and opens the
 * result exactly the way the upstream library documents it.
 */
class IndependentRecoveryIT {

    private static final String PASSWORD = "independent recovery passphrase";

    @TempDir
    Path tmp;

    @Test
    void workerVaultOpensWithUpstreamLibrariesOnly() throws Exception {
        Path source = tmp.resolve("source");
        Files.createDirectories(source.resolve("docs"));
        byte[] report = new byte[3 * 1024 * 1024 + 17];
        new Random(99).nextBytes(report);
        Files.write(source.resolve("docs").resolve("report.bin"), report);
        Files.writeString(source.resolve("hello.txt"), "hello from the worker");
        Path vault = tmp.resolve("vault");

        // 1. Create and fill the vault through the worker process.
        Path java = Path.of(System.getProperty("java.home"), "bin", "java");
        Path jar = Path.of(System.getProperty("lockwell.worker.jar"));
        Process p = new ProcessBuilder(java.toString(), "-Xmx512m", "--enable-native-access=ALL-UNNAMED", "-jar", jar.toString())
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        String vaultJson = jsonString(vault.toString());
        String sourceJson = jsonString(source.toString());
        List<String> lines = new ArrayList<>();
        try (OutputStream in = p.getOutputStream();
             BufferedReader out = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            send(in, "{\"v\":1,\"id\":1,\"op\":\"initialize\",\"vaultDir\":" + vaultJson + ",\"password\":\"" + PASSWORD + "\"}");
            String init = finalLine(out, 1, lines);
            assertTrue(init.contains("\"ok\":true"), init);
            String vaultId = extract(init, "engineVaultId");
            send(in, "{\"v\":1,\"id\":2,\"op\":\"authenticate\",\"vaultDir\":" + vaultJson + ",\"password\":\"" + PASSWORD + "\"}");
            String auth = finalLine(out, 2, lines);
            assertTrue(auth.contains("\"ok\":true"), auth);
            String handle = extract(auth, "handle");
            send(in, "{\"v\":1,\"id\":3,\"op\":\"importTree\",\"handle\":\"" + handle + "\",\"sourceRoot\":" + sourceJson + "}");
            String imported = finalLine(out, 3, lines);
            assertTrue(imported.contains("\"ok\":true"), imported);
            send(in, "{\"v\":1,\"id\":4,\"op\":\"shutdown\"}");
            assertTrue(finalLine(out, 4, lines).contains("\"ok\":true"));
            assertTrue(p.waitFor(60, TimeUnit.SECONDS));
            assertEquals(0, p.exitValue());

            // 2. Open it with upstream APIs only, the way any compatible client would.
            assertEquals(DirStructure.VAULT,
                    CryptoFileSystemProvider.checkDirStructureForVault(vault, "vault.cryptomator", "masterkey.cryptomator"));
            MasterkeyFileAccess access = new MasterkeyFileAccess(new byte[0], new SecureRandom());
            MasterkeyLoader loader = keyId -> {
                assertEquals(URI.create("masterkeyfile:masterkey.cryptomator"), keyId);
                return access.load(vault.resolve("masterkey.cryptomator"), PASSWORD);
            };
            CryptoFileSystemProperties props = CryptoFileSystemProperties.cryptoFileSystemProperties()
                    .withKeyLoader(loader)
                    .build();
            try (CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vault, props)) {
                assertArrayEquals(report, Files.readAllBytes(fs.getPath("/docs/report.bin")));
                assertEquals("hello from the worker", Files.readString(fs.getPath("/hello.txt")));
            }
            // The vault ID reported by the worker is the jti of the signed config.
            try (Masterkey key = access.load(vault.resolve("masterkey.cryptomator"), PASSWORD)) {
                String token = Files.readString(vault.resolve("vault.cryptomator"), StandardCharsets.US_ASCII);
                var config = org.cryptomator.cryptofs.VaultConfig.decode(token).verify(key.getEncoded(), 8);
                assertEquals(vaultId, config.getId());
            }
        } finally {
            if (p.isAlive()) {
                p.destroyForcibly();
            }
        }
    }

    private static void send(OutputStream in, String line) throws Exception {
        in.write((line + "\n").getBytes(StandardCharsets.UTF_8));
        in.flush();
    }

    /** Reads lines until the final response for {@code id}, skipping event lines. */
    private static String finalLine(BufferedReader out, int id, List<String> seen) throws Exception {
        String marker = "\"id\":" + id + ",";
        while (true) {
            String line = out.readLine();
            if (line == null) {
                throw new AssertionError("worker ended early. Lines so far: " + seen);
            }
            seen.add(line);
            if (line.contains(marker) && !line.contains("\"event\"")) {
                return line;
            }
        }
    }

    private static String extract(String line, String field) {
        Matcher m = Pattern.compile("\"" + field + "\":\"([^\"]+)\"").matcher(line);
        assertTrue(m.find(), line);
        return m.group(1);
    }

    private static String jsonString(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.append('"').toString();
    }
}
