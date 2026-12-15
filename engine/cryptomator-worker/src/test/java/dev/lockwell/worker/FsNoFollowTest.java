package dev.lockwell.worker;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Helpers that write metadata must act on a link itself, never on what it points to. */
class FsNoFollowTest {

    @TempDir
    Path tmp;

    /** A directory link: a junction on Windows (no administrator rights needed), a symbolic link elsewhere. */
    private Path dirLink(Path link, Path target) throws Exception {
        if (MountProviders.Os.current() == MountProviders.Os.WINDOWS) {
            Process mklink = new ProcessBuilder("cmd", "/c", "mklink", "/J", link.toString(), target.toString())
                    .redirectErrorStream(true).start();
            mklink.getInputStream().readAllBytes();
            assertTrue(mklink.waitFor(30, TimeUnit.SECONDS));
            assumeTrue(mklink.exitValue() == 0, "mklink /J failed");
        } else {
            try {
                Files.createSymbolicLink(link, target);
            } catch (IOException | UnsupportedOperationException e) {
                assumeTrue(false, "this account can't create symbolic links");
            }
        }
        return link;
    }

    @Test
    void settingAModificationTimeNeverFollowsALink() throws Exception {
        Path target = Files.createDirectory(tmp.resolve("outside"));
        FileTime original = FileTime.from(Instant.parse("2020-01-02T03:04:05Z"));
        Files.setLastModifiedTime(target, original);
        Path link = dirLink(tmp.resolve("link"), target);

        FileTime other = FileTime.from(Instant.parse("2011-06-07T08:09:10Z"));
        try {
            TreeOps.setTimes(link, new TreeOps.Times(other, other), tmp);
        } catch (WorkerException e) {
            // Refusing is fine too. What matters is that the target is untouched.
        }
        assertEquals(original, Files.getLastModifiedTime(target), "the link target's time changed");
        Files.delete(link);
    }

    @Test
    void settingAModificationTimeWorksOnRealFilesAndDirectories() throws Exception {
        Path file = Files.writeString(tmp.resolve("f.txt"), "x");
        Path dir = Files.createDirectory(tmp.resolve("d"));
        FileTime t = FileTime.from(Instant.parse("2019-05-06T07:08:09.123Z"));
        TreeOps.setTimes(file, new TreeOps.Times(t, t), tmp);
        TreeOps.setTimes(dir, new TreeOps.Times(t, t), tmp);
        assertEquals(t.toMillis(), Files.getLastModifiedTime(file).toMillis());
        assertEquals(t.toMillis(), Files.getLastModifiedTime(dir).toMillis());
    }
}
