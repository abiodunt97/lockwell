package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AccessMode;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The counting view confined to a folder of a vault, which is what a mount with a {@code root}
 * serves (protocol section 4.11). Nothing outside the folder can be reached: not by path, not
 * by {@code ..}, and not through a link inside the folder that points out of it (cryptofs
 * resolves link targets inside the vault, so a followed link could reach {@code .lockwell/}).
 * Counting works as without a root.
 */
class ConfinedViewTest {

    private static final char[] PASSWORD = "confined view password".toCharArray();
    private static final byte[] PRIMARY = "primary file bytes".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SECRET = "{\"primaryName\":\"Passport.pdf\"}".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path tmp;

    private CryptoFileSystem vault;
    private CountingFileSystem view;
    private Path root;

    @BeforeEach
    void build() throws Exception {
        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path vaultDir = tmp.resolve("vault");
        vaults.initialize(vaultDir, PASSWORD.clone());
        vault = vaults.authenticate(vaultDir, PASSWORD.clone()).fs();
        Files.createDirectory(vault.getPath("/.lockwell"));
        Files.write(vault.getPath("/.lockwell/item.json"), SECRET);
        Files.createDirectories(vault.getPath("/content/sub"));
        Files.write(vault.getPath("/content/primary.txt"), PRIMARY);
        Files.writeString(vault.getPath("/content/sub/x.txt"), "x");
        // Links that a vault made by another client could hold, pointing out of the folder.
        Files.createSymbolicLink(vault.getPath("/content/escape"), vault.getPath("../.lockwell/item.json"));
        Files.createSymbolicLink(vault.getPath("/content/absolute"), vault.getPath("/.lockwell/item.json"));
        Files.createSymbolicLink(vault.getPath("/content/dangling"), vault.getPath("../missing.txt"));
        Files.createSymbolicLink(vault.getPath("/content/dirlink"), vault.getPath("/.lockwell"));
        view = new CountingFileSystem(vault, vault.getPath("/content"));
        root = view.getPath("/content");
    }

    @AfterEach
    void close() throws IOException {
        vault.close();
    }

    private void assertSecretUntouched() throws IOException {
        assertArrayEquals(SECRET, Files.readAllBytes(vault.getPath("/.lockwell/item.json")));
    }

    @Test
    void everythingInsideTheRootWorksAndCounts() throws Exception {
        assertTrue(view.confined());
        assertArrayEquals(PRIMARY, Files.readAllBytes(root.resolve("primary.txt")));
        try (Stream<Path> listed = Files.list(root)) {
            assertEquals(List.of("absolute", "dangling", "dirlink", "escape", "primary.txt", "sub"),
                    listed.map(p -> p.getFileName().toString()).sorted().toList());
        }
        try (FileChannel channel = FileChannel.open(root.resolve("primary.txt"), StandardOpenOption.READ)) {
            assertEquals(1, view.handles().count());
            assertEquals(PRIMARY.length, channel.size());
        }
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(root.resolve("sub"))) {
            assertEquals(1, view.handles().count());
            entries.forEach(entry -> assertSame(view, entry.getFileSystem()));
        }
        assertEquals(0, view.handles().count());

        // An editor's save: a temporary file, then a rename over the original. A sidecar stays.
        byte[] saved = "saved".getBytes(StandardCharsets.UTF_8);
        Files.write(root.resolve("~$primary.txt"), "lock".getBytes(StandardCharsets.UTF_8));
        Files.write(root.resolve("primary.tmp"), saved);
        Files.move(root.resolve("primary.tmp"), root.resolve("primary.txt"), StandardCopyOption.REPLACE_EXISTING);
        assertArrayEquals(saved, Files.readAllBytes(vault.getPath("/content/primary.txt")));
        // A simple overwrite truncates: the output stream defaults survive the added no-follow option.
        Files.write(root.resolve("primary.txt"), new byte[]{'a'});
        assertArrayEquals(new byte[]{'a'}, Files.readAllBytes(vault.getPath("/content/primary.txt")));
        try (OutputStream o = Files.newOutputStream(root.resolve("made.txt"))) {
            o.write('m');
        }
        assertTrue(Files.exists(vault.getPath("/content/made.txt")));
        Files.createDirectory(root.resolve("new folder"));
        Files.delete(root.resolve("new folder"));
        assertEquals(0, view.handles().count());
    }

    @Test
    void nothingOutsideTheRootCanBeReached() throws Exception {
        Path secret = view.getPath("/.lockwell/item.json");
        Path dotDot = root.resolve("..").resolve(".lockwell").resolve("item.json");
        for (Path outside : List.of(secret, dotDot, view.getPath("/content/../.lockwell/item.json"))) {
            assertThrows(NoSuchFileException.class, () -> Files.readAllBytes(outside));
            assertThrows(NoSuchFileException.class, () -> Files.readAttributes(outside, BasicFileAttributes.class));
            assertThrows(NoSuchFileException.class, () -> Files.newOutputStream(outside));
            assertThrows(NoSuchFileException.class, () -> Files.delete(outside));
            assertThrows(NoSuchFileException.class, () -> outside.getFileSystem().provider().checkAccess(outside, AccessMode.READ));
            assertThrows(NoSuchFileException.class, () -> Files.move(outside, root.resolve("stolen.json")));
            assertThrows(NoSuchFileException.class, () -> Files.copy(outside, root.resolve("stolen.json")));
            assertThrows(NoSuchFileException.class, () -> outside.toRealPath());
            assertFalse(Files.exists(outside));
            assertNull(Files.getFileAttributeView(outside, BasicFileAttributeView.class));
        }
        assertThrows(NoSuchFileException.class, () -> Files.newDirectoryStream(view.getPath("/")));
        assertThrows(NoSuchFileException.class, () -> Files.newDirectoryStream(view.getPath("/.lockwell")));
        assertThrows(NoSuchFileException.class, () -> Files.createDirectory(view.getPath("/new")));
        assertThrows(NoSuchFileException.class, () -> Files.move(root.resolve("primary.txt"), view.getPath("/moved.txt")));
        assertThrows(NoSuchFileException.class, () -> Files.write(view.getPath("/.lockwell/item.json"), new byte[]{1}));
        assertFalse(Files.exists(view.getPath("/new")));
        assertTrue(Files.exists(vault.getPath("/content/primary.txt")));
        assertSecretUntouched();
        assertEquals(0, view.handles().count(), "refused opens don't count");
    }

    @Test
    void linksAreNeverFollowed() throws Exception {
        for (String name : List.of("escape", "absolute", "dirlink")) {
            Path link = root.resolve(name);
            assertThrows(Exception.class, () -> Files.readAllBytes(link), name);
            assertThrows(Exception.class, () -> Files.newOutputStream(link), name);
            assertThrows(Exception.class, () -> FileChannel.open(link, StandardOpenOption.WRITE), name);
            assertThrows(Exception.class, () -> Files.newDirectoryStream(link), name);
            // Attributes are the link's own, also when no option asks for that.
            assertTrue(Files.readAttributes(link, BasicFileAttributes.class).isSymbolicLink(), name);
            assertTrue(Files.isSymbolicLink(link), name);
            assertFalse(Files.isRegularFile(link), name);
            assertFalse(Files.isDirectory(link), name);
            assertEquals(link, link.toRealPath(), name);
        }
        // Times are set on the link itself. The target keeps its own.
        FileTime before = Files.getLastModifiedTime(vault.getPath("/.lockwell/item.json"));
        FileTime other = FileTime.from(Instant.parse("2011-06-07T08:09:10Z"));
        try {
            Files.setLastModifiedTime(root.resolve("escape"), other);
        } catch (IOException | UnsupportedOperationException e) {
            // Refusing is fine too.
        }
        assertEquals(before, Files.getLastModifiedTime(vault.getPath("/.lockwell/item.json")));
        // A copy of a link is a link, never the target's content.
        Files.copy(root.resolve("escape"), root.resolve("copy"));
        assertTrue(Files.isSymbolicLink(vault.getPath("/content/copy")));
        // The access check looks at the link: a dangling one is still there.
        root.getFileSystem().provider().checkAccess(root.resolve("dangling"), AccessMode.READ);
        assertFalse(Files.isSameFile(root.resolve("escape"), root.resolve("absolute")));
        assertTrue(Files.isSameFile(root.resolve("escape"), root.resolve("sub").resolve("..").resolve("escape")));
        assertSecretUntouched();
        assertEquals(0, view.handles().count());
    }

    @Test
    void linksCantBeCreatedAndTheRootStays() throws Exception {
        assertThrows(AccessDeniedException.class,
                () -> Files.createSymbolicLink(root.resolve("new-link"), view.getPath("../.lockwell/item.json")));
        assertThrows(AccessDeniedException.class, () -> Files.createLink(root.resolve("hard"), root.resolve("primary.txt")));
        assertFalse(Files.exists(root.resolve("new-link"), LinkOption.NOFOLLOW_LINKS));
        assertThrows(AccessDeniedException.class, () -> Files.delete(root));
        assertThrows(AccessDeniedException.class, () -> Files.deleteIfExists(root));
        assertThrows(AccessDeniedException.class, () -> Files.move(root, root.resolve("sub").resolve("inner")));
        assertThrows(AccessDeniedException.class,
                () -> Files.move(root.resolve("primary.txt"), root, StandardCopyOption.REPLACE_EXISTING));
        assertThrows(AccessDeniedException.class,
                () -> Files.copy(root.resolve("primary.txt"), root, StandardCopyOption.REPLACE_EXISTING));
        assertTrue(Files.isDirectory(vault.getPath("/content")));
        assertArrayEquals(PRIMARY, Files.readAllBytes(vault.getPath("/content/primary.txt")));
    }

    @Test
    void theVaultRootMeansNoConfinement() throws Exception {
        CountingFileSystem whole = new CountingFileSystem(vault, vault.getPath("/"));
        assertFalse(whole.confined());
        assertArrayEquals(SECRET, Files.readAllBytes(whole.getPath("/.lockwell/item.json")));
        assertFalse(new CountingFileSystem(vault).confined());
        assertThrows(IllegalArgumentException.class, () -> new CountingFileSystem(vault, vault.getPath("content")));
        // The unconfined view keeps the wrapped filesystem's behaviour: links are followed. That's
        // why a confined view must never follow one.
        assertArrayEquals(SECRET, Files.readAllBytes(whole.getPath("/content/absolute")));
        assertArrayEquals(SECRET, Files.readAllBytes(vault.getPath("/content/absolute")));
    }

    @Test
    void streamsAndChannelsInsideTheRootStillCount() throws Exception {
        try (InputStream in = Files.newInputStream(root.resolve("primary.txt"));
             FileChannel ch = FileChannel.open(root.resolve("sub").resolve("x.txt"), Set.of(StandardOpenOption.READ))) {
            assertEquals(2, view.handles().count());
            assertArrayEquals(PRIMARY, in.readAllBytes());
            assertEquals(1, ch.size());
        }
        try {
            Files.readAllBytes(root.resolve("escape"));
            fail("a link must not be followed");
        } catch (IOException | UnsupportedOperationException expected) {
            assertEquals(0, view.handles().count(), "a failed open gives its count back");
        }
    }
}
