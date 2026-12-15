package dev.lockwell.worker;

import org.cryptomator.integrations.mount.Mount;
import org.cryptomator.integrations.mount.Mountpoint;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code writeMetadata} and {@code readMetadata} (protocol section 4.16): strict JSON objects of
 * at most 64 KiB, only under {@code .lockwell/}, replaced atomically, encrypted like any vault
 * file, and refused with the documented codes when anything is off.
 */
class MetadataTest {

    private static final char[] PASSWORD = "metadata test password".toCharArray();
    private static final String ITEM = ".lockwell/item.json";
    private static final String DOC =
            "{\"schemaVersion\":1,\"kind\":\"file\",\"primaryName\":\"Zebra-Quokka Passport.pdf\",\"createdAtUnix\":1733300000}";

    @TempDir
    Path tmp;

    private Path vaultDir;
    private VaultOps.Opened opened;
    private Session session;
    private final SecureRandom random = new SecureRandom();

    @BeforeEach
    void openVault() throws WorkerException {
        VaultOps vaults = new VaultOps(new MasterkeyFiles(random));
        vaultDir = tmp.resolve("vault");
        vaults.initialize(vaultDir, PASSWORD.clone());
        opened = vaults.authenticate(vaultDir, PASSWORD.clone());
        session = new Session("0123456789abcdef0123456789abcdef", vaultDir, opened);
    }

    @AfterEach
    void closeVault() throws IOException {
        opened.fs().close();
    }

    private static ErrorCode code(Executable call) {
        return assertThrows(WorkerException.class, call).code();
    }

    private Path vaultPath(String rel) {
        return opened.fs().getPath("/" + rel);
    }

    private Object read(String path) throws WorkerException {
        return Metadata.read(session, path).get("json");
    }

    private static String nested(int depth) {
        return "{\"a\":".repeat(depth - 1) + "{}" + "}".repeat(depth - 1);
    }

    @Test
    void theJsonRuleIsStrict() {
        for (String ok : new String[]{"{}", " {\"a\":1} \n", DOC, "{\"a\":[1,2.5,-0,1e-400,true,null,\"\\u0000\"]}",
                "{\"emoji\":\"\ud83d\udd12\",\"escaped\":\"\\ud83d\\udd12\"}", nested(Metadata.MAX_DEPTH),
                "{\"big\":" + "9".repeat(300) + "}"}) {
            assertNull(Metadata.problem(ok), ok);
        }
        String atLimit = "{\"x\":\"" + "a".repeat(Metadata.MAX_BYTES - 8) + "\"}";
        assertEquals(Metadata.MAX_BYTES, atLimit.getBytes(StandardCharsets.UTF_8).length);
        assertNull(Metadata.problem(atLimit));
        String overLimit = "{\"x\":\"" + "a".repeat(Metadata.MAX_BYTES - 7) + "\"}";
        assertTrue(Metadata.problem(overLimit).contains("64 KiB"));
        for (String bad : new String[]{"", " ", "[]", "1", "\"x\"", "null", "{} {}", "{}x", "{", "{\"a\":1,\"a\":2}",
                "{\"o\":{\"k\":1,\"k\":2}}", nested(Metadata.MAX_DEPTH + 1), "{\"a\":1e400}", "{\"a\":-1e400}",
                "{\"a\":" + "9".repeat(400) + "}", "{\"a\":NaN}", "{\"a\":\"\\ud800\"}", "{\"\\udc00\":1}", "{'a':1}",
                "{\"a\":1,}", "{/*c*/}", "{\"a\":01}", "\ufeff{}", "{\"a\":\"\ud800\"}", "{\"a\":\"line\nbreak\"}"}) {
            assertTrue(Metadata.problem(bad) != null, bad);
        }
        // Reasons never repeat the content.
        assertFalse(Metadata.problem("{\"secret-name\":1,\"secret-name\":2}").contains("secret"));
    }

    @Test
    void writeThenReadAndReplace() throws Exception {
        assertNull(read(ITEM), "nothing written yet: no .lockwell folder");
        assertEquals(Map.of(), Metadata.write(session, ITEM, DOC, random));
        assertEquals(DOC, read(ITEM));
        String second = "{\"schemaVersion\":1,\"kind\":\"file\",\"primaryName\":\"Renamed.pdf\",\"createdAtUnix\":1}";
        Metadata.write(session, ITEM, second, random);
        assertEquals(second, read(ITEM));
        try (Stream<Path> listed = Files.list(vaultPath(".lockwell"))) {
            assertEquals(List.of("item.json"), listed.map(p -> p.getFileName().toString()).toList(),
                    "no temporary file is left behind");
        }
        assertNull(read(".lockwell/other.json"), "the folder exists but the file doesn't");
        Metadata.write(session, ".lockwell/sub/deeper.json", "{}", random);
        assertEquals("{}", read(".lockwell/sub/deeper.json"));

        // Encrypted like every vault file: neither the name nor the content is on disk in clear.
        try (Stream<Path> all = Files.walk(vaultDir)) {
            for (Path p : all.filter(Files::isRegularFile).toList()) {
                String raw = new String(Files.readAllBytes(p), StandardCharsets.ISO_8859_1);
                assertFalse(raw.contains("Renamed") || raw.contains("primaryName") || raw.contains("item.json"), p.toString());
                // Next to the vault's folders there's the spare key file, which has Lockwell's name.
                boolean item = p.startsWith(vaultDir.resolve("d"));
                assertFalse(item && vaultDir.relativize(p).toString().contains("lockwell"), "a clear name on disk");
            }
        }
    }

    @Test
    void pathsMustBeInsideTheMetadataFolder() throws Exception {
        for (String bad : new String[]{"item.json", ".lockwell", ".lockwell/", "content/item.json", ".lockwell/../item.json",
                ".lockwell//item.json", "/.lockwell/item.json", ".lockwell/a:b.json", ".lockwell/con", ".Lockwell/item.json",
                ".lockwell/item.json."}) {
            assertEquals(ErrorCode.PATH_UNSAFE, code(() -> Metadata.write(session, bad, "{}", random)), bad);
            assertEquals(ErrorCode.PATH_UNSAFE, code(() -> Metadata.read(session, bad)), bad);
        }
        assertFalse(Files.exists(vaultPath(".lockwell")));
    }

    @Test
    void invalidDocumentsAreRefusedAndNothingIsWritten() {
        for (String bad : new String[]{"[]", "{\"a\":1,\"a\":2}", "{", "{\"a\":\"\\ud800\"}",
                "{\"x\":\"" + "a".repeat(Metadata.MAX_BYTES) + "\"}"}) {
            assertEquals(ErrorCode.PROTOCOL, code(() -> Metadata.write(session, ITEM, bad, random)));
        }
        assertFalse(Files.exists(vaultPath(".lockwell")));
    }

    @Test
    void readRefusesDamagedDocuments() throws Exception {
        Files.createDirectory(vaultPath(".lockwell"));
        Files.write(vaultPath(".lockwell/big.json"), ("{\"x\":\"" + "a".repeat(Metadata.MAX_BYTES) + "\"}").getBytes(StandardCharsets.UTF_8));
        Files.write(vaultPath(".lockwell/latin1.json"), new byte[]{'{', '"', (byte) 0xe9, '"', ':', '1', '}'});
        Files.writeString(vaultPath(".lockwell/array.json"), "[1,2]");
        Files.writeString(vaultPath(".lockwell/dup.json"), "{\"a\":1,\"a\":1}");
        for (String name : new String[]{"big", "latin1", "array", "dup"}) {
            assertEquals(ErrorCode.UNSUPPORTED_FORMAT, code(() -> Metadata.read(session, ".lockwell/" + name + ".json")), name);
        }
    }

    @Test
    void linksFoldersAndFilesInTheWayAreRefused() throws Exception {
        Files.createDirectory(vaultPath("content"));
        Files.writeString(vaultPath("content/target.json"), "{\"untouched\":true}");
        Files.createDirectory(vaultPath(".lockwell"));
        Files.createSymbolicLink(vaultPath(".lockwell/link.json"), opened.fs().getPath("../content/target.json"));
        Files.createDirectory(vaultPath(".lockwell/folder.json"));
        Files.createSymbolicLink(vaultPath(".lockwell/dirlink"), opened.fs().getPath("../content"));

        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> Metadata.read(session, ".lockwell/link.json")));
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> Metadata.write(session, ".lockwell/link.json", "{}", random)));
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> Metadata.write(session, ".lockwell/dirlink/x.json", "{}", random)));
        assertEquals(ErrorCode.PATH_UNSAFE, code(() -> Metadata.read(session, ".lockwell/dirlink/target.json")));
        assertEquals(ErrorCode.INVALID_SELECTION, code(() -> Metadata.read(session, ".lockwell/folder.json")));
        assertEquals(ErrorCode.INVALID_SELECTION, code(() -> Metadata.write(session, ".lockwell/folder.json", "{}", random)));
        assertEquals("{\"untouched\":true}", Files.readString(vaultPath("content/target.json")), "a link target is never written");
        try (Stream<Path> listed = Files.list(vaultPath("content"))) {
            assertEquals(1, listed.count());
        }
    }

    @Test
    void aMetadataFolderThatIsAFileIsRefused() throws Exception {
        Files.writeString(vaultPath(".lockwell"), "not a folder");
        assertEquals(ErrorCode.INVALID_SELECTION, code(() -> Metadata.write(session, ITEM, "{}", random)));
        assertEquals(ErrorCode.INVALID_SELECTION, code(() -> Metadata.read(session, ITEM)));
    }

    @Test
    void writesAreRefusedWhileMountedReadsAreNot() throws Exception {
        Metadata.write(session, ITEM, DOC, random);
        session.mount = new Mount() {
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
        };
        assertEquals(ErrorCode.ITEM_BUSY, code(() -> Metadata.write(session, ITEM, "{}", random)));
        assertEquals(DOC, read(ITEM));
        session.mount = null;
    }

    @Test
    void theResultOfAMissingDocumentIsAnExplicitNull() throws Exception {
        Map<String, Object> result = Metadata.read(session, ITEM);
        assertTrue(result.containsKey("json"));
        assertNull(result.get("json"));
        // It renders as JSON null on the wire.
        String line = new String(Protocol.render(g -> {
            g.writeFieldName("result");
            Protocol.writeValue(g, new HashMap<>(result));
        }), StandardCharsets.UTF_8);
        assertEquals("{\"result\":{\"json\":null}}", line);
    }
}
