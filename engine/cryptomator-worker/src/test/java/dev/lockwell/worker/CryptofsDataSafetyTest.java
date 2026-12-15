package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Bugs of cryptofs 2.8.0 that lost a saved file or froze the drive (docs/audit-2026-12-15.md,
 * finding 1), gone in 2.12.1. Each of these fails with 2.8.0, so a change of the library version
 * can't bring one back.
 */
class CryptofsDataSafetyTest {

    private static final char[] PASSWORD = "data safety password".toCharArray();

    @TempDir
    Path tmp;
    private final VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
    private Path vault;

    @BeforeEach
    void createVault() throws Exception {
        vault = tmp.resolve("vault");
        vaults.initialize(vault, PASSWORD.clone());
    }

    private static byte[] read(FileChannel channel) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate((int) channel.size());
        while (buffer.hasRemaining() && channel.read(buffer, buffer.position()) >= 0) {
            // Until the file is read.
        }
        return buffer.array();
    }

    /**
     * An editor saves by renaming the old file away and the new one into place, while another
     * program still reads the old file, and then saves once more in place. From 147 bytes of name
     * on, the file is stored in a folder of its own, and cryptofs 2.8.0 then wrote the second save
     * with the old file's key: readable until every program closed it, then never again.
     */
    @Test
    void aFileSavedWhileTheOldOneIsStillOpenStaysReadable() throws Exception {
        for (String name : List.of("short.txt", "L".repeat(142) + ".txt", "L".repeat(143) + ".txt", "L".repeat(196) + ".txt")) {
            byte[] saved = ("the version the user saved, " + name).getBytes(StandardCharsets.UTF_8);
            try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
                Path target = fs.getPath("/" + name);
                Path backup = fs.getPath("/backup.txt");
                Path temp = fs.getPath("/temp.txt");
                byte[] old = "the old version".getBytes(StandardCharsets.UTF_8);
                Files.write(target, old);
                Files.writeString(temp, "the first save");
                try (FileChannel reader = FileChannel.open(target, StandardOpenOption.READ)) {
                    Files.move(target, backup);
                    Files.move(temp, target);
                    try (FileChannel writer = FileChannel.open(target, StandardOpenOption.WRITE)) {
                        writer.write(ByteBuffer.wrap(saved), 0);
                        writer.truncate(saved.length);
                    }
                    assertArrayEquals(old, read(reader), "the reader keeps the old version");
                }
                assertArrayEquals(saved, Files.readAllBytes(target), name.length() + " characters, after every program closed it");
                assertArrayEquals(old, Files.readAllBytes(backup));
                Files.delete(backup);
            }
            try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
                assertArrayEquals(saved, Files.readAllBytes(fs.getPath("/" + name)), name.length() + " characters, after the next unlock");
            }
        }
    }

    /**
     * A folder whose record ({@code dir.c9r}) is empty, which a power cut can leave. cryptofs 2.8.0
     * answered the first question about it with an error and never answered the second one, so
     * every program that looked at the folder hung, and the drive with them.
     */
    @Test
    void aFolderWhoseRecordIsEmptyNeverHangs() throws Exception {
        try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
            Files.createDirectory(fs.getPath("/folder"));
            Files.writeString(fs.getPath("/folder/inside.txt"), "synthetic");
        }
        try (Stream<Path> stored = Files.walk(vault.resolve("d"))) {
            List<Path> records = stored.filter(p -> p.endsWith("dir.c9r")).toList();
            assertEquals(1, records.size());
            Files.write(records.getFirst(), new byte[0]);
        }
        CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs();
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> {
            for (int i = 0; i < 3; i++) {
                assertThrows(IOException.class, () -> Files.readAttributes(fs.getPath("/folder"), BasicFileAttributes.class));
                assertThrows(IOException.class, () -> Files.newDirectoryStream(fs.getPath("/folder")).close());
                assertThrows(IOException.class, () -> Files.readAllBytes(fs.getPath("/folder/inside.txt")));
            }
            fs.close();
        });
    }

    /** Storage that takes only part of a block at a time (a nearly full disk, some network shares). */
    private static final class ShortWrites extends HookedStorage.Forwarding {
        private final AtomicInteger cut;

        ShortWrites(FileChannel inner, AtomicInteger cut) {
            super(inner);
            this.cut = cut;
        }

        @Override
        public int write(ByteBuffer src, long position) throws IOException {
            if (src.remaining() < 2) {
                return inner.write(src, position);
            }
            cut.incrementAndGet();
            ByteBuffer part = src.duplicate().limit(src.position() + src.remaining() / 2);
            int written = inner.write(part, position);
            src.position(src.position() + written);
            return written;
        }
    }

    /**
     * A write of an encrypted block that storage only took in part. cryptofs 2.8.0 counted it as
     * done, which left a damaged block without an error.
     */
    @Test
    void aPartlyWrittenBlockIsWrittenToItsEnd() throws Exception {
        byte[] data = new byte[100_000];
        new Random(8).nextBytes(data);
        HookedStorage storage = new HookedStorage();
        AtomicInteger cut = new AtomicInteger();
        try (CryptoFileSystem fs = storage.openVault(vault, PASSWORD.clone())) {
            storage.opened = (path, channel) -> new ShortWrites(channel, cut);
            Files.write(fs.getPath("/report.bin"), data);
            storage.opened = (path, channel) -> channel;
            assertTrue(cut.get() > 0, "the blocks were written in parts");
            assertArrayEquals(data, Files.readAllBytes(fs.getPath("/report.bin")));
        }
        try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
            assertArrayEquals(data, Files.readAllBytes(fs.getPath("/report.bin")));
        }
    }

    /** Storage that fills up in the middle of a block: it takes the first half, then nothing more. */
    private static final class FullDisk extends HookedStorage.Forwarding {
        private final AtomicBoolean full;

        FullDisk(FileChannel inner, AtomicBoolean full) {
            super(inner);
            this.full = full;
        }

        @Override
        public int write(ByteBuffer src, long position) throws IOException {
            if (position == 0) {
                // The file's header still fits.
                return inner.write(src, position);
            }
            if (full.getAndSet(true)) {
                throw new IOException("There is not enough space on the disk");
            }
            ByteBuffer part = src.duplicate().limit(src.position() + src.remaining() / 2);
            int written = inner.write(part, position);
            src.position(src.position() + written);
            return written;
        }
    }

    /**
     * The disk fills up while a file's last block is written. The save must fail loudly, and the
     * mount must count the file as one whose changes didn't reach storage (protocol section 4.11).
     */
    @Test
    void aBlockThatStorageTookOnlyInPartIsAFailedWrite() throws Exception {
        HookedStorage storage = new HookedStorage();
        AtomicBoolean full = new AtomicBoolean();
        CryptoFileSystem fs = storage.openVault(vault, PASSWORD.clone());
        CountingFileSystem mounted = new CountingFileSystem(fs);
        Files.writeString(mounted.getPath("/fits.txt"), "fits");
        assertEquals(0, mounted.failedWrites());
        storage.opened = (path, channel) -> new FullDisk(channel, full);
        assertThrows(IOException.class, () -> Files.write(mounted.getPath("/last.txt"), new byte[500],
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE));
        assertTrue(full.get());
        assertEquals(1, mounted.failedWrites(), "the mount says that a save was lost");
        storage.opened = (path, channel) -> channel;
        assertEquals("fits", Files.readString(mounted.getPath("/fits.txt")));
        fs.close();
    }

    /** The same save over a file's exact name, the way most editors do it, with the old file open. */
    @Test
    void aFileReplacedWhileItIsOpenStaysReadable() throws Exception {
        for (String name : List.of("short.txt", "M".repeat(170) + ".txt")) {
            try (CryptoFileSystem fs = vaults.authenticate(vault, PASSWORD.clone()).fs()) {
                Path target = fs.getPath("/" + name);
                Files.writeString(target, "the old version");
                Files.writeString(fs.getPath("/temp.txt"), "the first save");
                try (FileChannel reader = FileChannel.open(target, StandardOpenOption.READ)) {
                    try {
                        Files.move(fs.getPath("/temp.txt"), target, StandardCopyOption.REPLACE_EXISTING);
                    } catch (IOException e) {
                        // Windows refuses to replace a file another program reads. Nothing changed then.
                        assertEquals("the old version", Files.readString(target));
                        continue;
                    }
                    Files.writeString(target, "the second save");
                    assertTrue(reader.isOpen());
                }
                assertEquals("the second save", Files.readString(target), name);
            }
        }
    }
}
