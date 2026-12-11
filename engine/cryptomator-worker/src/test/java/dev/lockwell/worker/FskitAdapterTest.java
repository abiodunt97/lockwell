package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.cryptomator.frontend.fuse.FileNameTranscoder;
import org.cryptomator.frontend.fuse.FuseNioAdapter;
import org.cryptomator.jfuse.api.DirFiller;
import org.cryptomator.jfuse.api.Errno;
import org.cryptomator.jfuse.api.FuseOperations.Operation;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Proxy;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FskitAdapterTest {

    private static final int ENOENT = 2;
    private static final int EACCES = 13;
    private static final int EROFS = 30;
    private static final int EINVAL = 22;
    private static final int EEXIST = 17;
    private static final int ENOTDIR = 20;
    private static final int ENOTEMPTY = 66;
    private static final int EIO = 5;
    private static final int EPERM = 1;

    @TempDir
    Path tmp;

    /** An FSKit adapter serving {@link #tmp}, a folder of the default file system. */
    private FskitAdapter fskit(FuseNioAdapter inner) {
        return fskit(inner, false);
    }

    private FskitAdapter fskit(FuseNioAdapter inner, boolean readOnly) {
        return new FskitAdapter(inner, tmp, FileNameTranscoder.transcoder(), readOnly);
    }

    private LinuxFuseAdapter linux(FuseNioAdapter inner) {
        return new LinuxFuseAdapter(inner, tmp, FileNameTranscoder.transcoder(), false);
    }

    /** A file system that records each call and answers 0, with {@code ops} as its operations. */
    private static final class Recorder {
        final List<String> calls = new ArrayList<>();
        final FuseNioAdapter adapter;

        Recorder(Set<Operation> ops) {
            Errno errno = (Errno) Proxy.newProxyInstance(Errno.class.getClassLoader(), new Class<?>[]{Errno.class},
                    (proxy, method, args) -> switch (method.getName()) {
                        case "enoent" -> ENOENT;
                        case "eacces" -> EACCES;
                        case "erofs" -> EROFS;
                        case "einval" -> EINVAL;
                        case "eexist" -> EEXIST;
                        case "enotdir" -> ENOTDIR;
                        case "enotempty" -> ENOTEMPTY;
                        case "eio" -> EIO;
                        default -> 99;
                    });
            adapter = (FuseNioAdapter) Proxy.newProxyInstance(FuseNioAdapter.class.getClassLoader(),
                    new Class<?>[]{FuseNioAdapter.class}, (proxy, method, args) -> {
                        switch (method.getName()) {
                            case "errno":
                                return errno;
                            case "supportedOperations":
                                return EnumSet.copyOf(ops);
                            case "isInUse":
                                return false;
                            case "close":
                                calls.add("close");
                                return null;
                            case "readdir":
                                DirFiller filler = (DirFiller) args[1];
                                for (String name : List.of(".", "..", "a.txt", "._a.txt", ".DS_Store", "sub")) {
                                    filler.fill(name, s -> { }, 0, 0);
                                }
                                calls.add("readdir");
                                return 0;
                            default:
                                String call = method.getName() + (args != null && args.length > 0 && args[0] instanceof String p ? " " + p : "");
                                if (method.getName().equals("fsync") || method.getName().equals("rename")) {
                                    call += " " + args[method.getName().equals("fsync") ? 1 : 2];
                                }
                                calls.add(call);
                                return 0;
                        }
                    });
        }
    }

    private static Recorder readWrite() {
        return new Recorder(EnumSet.of(Operation.GET_ATTR, Operation.READ_DIR, Operation.CREATE, Operation.MKDIR,
                Operation.FSYNC, Operation.RELEASE, Operation.RENAME));
    }

    @Test
    void appleDoubleNamesAreRecognisedByTheirLastName() {
        for (String path : List.of("/._a.txt", "/dir/._b", "/.DS_Store", "/dir/.DS_Store", "/._")) {
            assertTrue(FskitAdapter.isAppleDouble(path), path);
        }
        for (String path : List.of("/a.txt", "/a._b", "/._dir/a.txt", "/.DS_Store2", "/x.DS_Store", "/")) {
            assertFalse(FskitAdapter.isAppleDouble(path), path);
        }
    }

    @Test
    void ownersAreAcceptedAndIgnoredOnAReadWriteMount() {
        Recorder inner = readWrite();
        FskitAdapter fs = fskit(inner.adapter);
        assertTrue(fs.supportedOperations().contains(Operation.CHOWN));
        assertEquals(0, fs.chown("/new.txt", 501, 20, null));
        assertTrue(inner.calls.isEmpty(), "nothing reaches the vault");
        // A file system that can't create anything never needs it.
        FskitAdapter noCreate = fskit(new Recorder(EnumSet.of(Operation.GET_ATTR)).adapter);
        assertFalse(noCreate.supportedOperations().contains(Operation.CHOWN));
    }

    /** FSKit mounts always serve the read-write adapter. A read-only mount refuses chown like any change. */
    @Test
    void ownersAreRefusedOnAReadOnlyMount() {
        Recorder inner = readWrite();
        FskitAdapter fs = fskit(inner.adapter, true);
        assertEquals(-EROFS, fs.chown("/a.txt", 501, 20, null));
        assertEquals(-ENOENT, fs.chown("/._a.txt", 501, 20, null));
        assertTrue(inner.calls.isEmpty(), "nothing reaches the vault");
    }

    /**
     * fuse-nio-adapter has no flush, so a save that failed at close looked like it worked. The
     * flush forces the open file (fsync, not a data-only sync) and passes the answer on.
     */
    @Test
    void closingAFileForcesIt() {
        Recorder inner = readWrite();
        FskitAdapter fs = fskit(inner.adapter);
        assertTrue(fs.supportedOperations().contains(Operation.FLUSH));
        assertEquals(0, fs.flush("/a.txt", null));
        assertEquals(List.of("fsync /a.txt 0"), inner.calls);
        // A file system that can't force anything gets no flush.
        assertFalse(fskit(new Recorder(EnumSet.of(Operation.GET_ATTR)).adapter).supportedOperations()
                .contains(Operation.FLUSH));
    }

    /** Linux: the same flush, and renameat2 flags are refused instead of ignored. */
    @Test
    void linuxRefusesRenameFlagsAndForcesOnClose() {
        Recorder inner = readWrite();
        LinuxFuseAdapter fs = linux(inner.adapter);
        int renameNoReplace = 1;
        int renameExchange = 2;
        assertEquals(-EINVAL, fs.rename("/a.txt", "/b.txt", renameExchange));
        assertEquals(-EINVAL, fs.rename("/a.txt", "/b.txt", renameNoReplace));
        assertTrue(inner.calls.isEmpty(), "nothing reaches the vault: " + inner.calls);
        assertEquals(0, fs.rename("/a.txt", "/b.txt", 0));
        assertTrue(fs.supportedOperations().contains(Operation.FLUSH));
        assertFalse(fs.supportedOperations().contains(Operation.CHOWN), "only FSKit needs chown");
        assertEquals(0, fs.flush("/b.txt", null));
        assertEquals(List.of("rename /a.txt 0", "fsync /b.txt 0"), inner.calls);
        // AppleDouble names are ordinary names on Linux.
        assertEquals(0, fs.create("/._a.txt", 0644, null));
    }

    @Test
    void appleDoubleFilesCantBeSeenOrCreated() {
        Recorder inner = readWrite();
        FskitAdapter fs = fskit(inner.adapter);
        assertEquals(-ENOENT, fs.getattr("/._a.txt", null, null));
        assertEquals(-ENOENT, fs.getattr("/sub/.DS_Store", null, null));
        assertEquals(-EACCES, fs.create("/._a.txt", 0644, null));
        assertEquals(-EACCES, fs.mkdir("/._dir", 0755));
        assertEquals(-EACCES, fs.mknod("/.DS_Store", (short) 0644, 0));
        assertEquals(-EACCES, fs.symlink("/a.txt", "/._link"));
        assertEquals(-EACCES, fs.rename("/a.txt", "/._a.txt", 0));
        assertEquals(-EACCES, fs.rename("/._a.txt", "/a.txt", 0));
        assertEquals(-ENOENT, fs.chown("/._a.txt", 501, 20, null));
        assertTrue(inner.calls.isEmpty(), "none of these reach the vault: " + inner.calls);
        // Everything else goes through.
        assertEquals(0, fs.getattr("/a.txt", null, null));
        assertEquals(0, fs.create("/a.txt", 0644, null));
        assertEquals(List.of("getattr /a.txt", "create /a.txt"), inner.calls);
    }

    /**
     * A new link is refused with EPERM, what a file system without links answers. The counting
     * view refuses it too, and fuse-nio-adapter turned that into EIO, an input/output error.
     */
    @Test
    void linksAreRefusedAsUnsupported() {
        Recorder inner = readWrite();
        assertEquals(-EPERM, fskit(inner.adapter).symlink("/a.txt", "/link"));
        assertEquals(-EPERM, linux(inner.adapter).symlink("/a.txt", "/link"));
        assertEquals(-EROFS, fskit(inner.adapter, true).symlink("/a.txt", "/link"));
        assertEquals(-EACCES, fskit(inner.adapter).symlink("/a.txt", "/._link"));
        assertTrue(inner.calls.isEmpty(), "none of these reach the vault: " + inner.calls);
    }

    @Test
    void listingsLeaveAppleDoubleFilesOut() {
        FskitAdapter fs = fskit(readWrite().adapter);
        List<String> listed = new ArrayList<>();
        DirFiller filler = (name, stat, offset, flags) -> {
            listed.add(name);
            return 0;
        };
        assertEquals(0, fs.readdir("/", filler, 0, null, 0));
        assertEquals(List.of(".", "..", "a.txt", "sub"), listed);
    }

    /** jfuse's FuseOperationsDecorator doesn't pass these 3 on, so FskitAdapter does. */
    @Test
    void operationsTheDecoratorMissesStillReachTheFileSystem() throws Exception {
        Recorder inner = readWrite();
        FskitAdapter fs = fskit(inner.adapter);
        fs.ioctl("/a", 0, null, null, 0, null);
        fs.flock("/a", null, 0);
        fs.fallocate("/a", 0, 0, 0, null);
        fs.close();
        assertEquals(List.of("ioctl /a", "flock /a", "fallocate /a", "close"), inner.calls);
    }

    /**
     * fuse-nio-adapter's rmdir deleted a folder's {@code ._*} and {@code .DS_Store} files first,
     * also when they were all it held, and they're hidden on a macOS mount. rmdir now deletes
     * only an empty folder, counting every entry, and never calls the wrapped rmdir.
     */
    @Test
    void rmdirNeverDeletesWhatIsInTheFolder() throws Exception {
        Recorder inner = readWrite();
        FskitAdapter fs = fskit(inner.adapter);
        Path hidden = Files.createDirectory(tmp.resolve("only-hidden"));
        Files.writeString(hidden.resolve("._a.txt"), "protected with the folder");
        Files.writeString(hidden.resolve(".DS_Store"), "finder");
        assertEquals(-ENOTEMPTY, fs.rmdir("/only-hidden"));
        assertTrue(Files.exists(hidden.resolve("._a.txt")) && Files.exists(hidden.resolve(".DS_Store")), "nothing inside is deleted");

        Path empty = Files.createDirectory(tmp.resolve("empty"));
        assertEquals(0, fs.rmdir("/empty"));
        assertFalse(Files.exists(empty));
        Files.writeString(tmp.resolve("file.txt"), "a file");
        assertEquals(-ENOTDIR, fs.rmdir("/file.txt"));
        assertEquals(-ENOENT, fs.rmdir("/missing"));
        assertEquals(-ENOENT, fs.rmdir("/._dir"), "hidden names stay hidden");
        assertTrue(inner.calls.isEmpty(), "fuse-nio-adapter's rmdir is never used: " + inner.calls);

        // On Linux the same names are ordinary files.
        Recorder linuxInner = readWrite();
        LinuxFuseAdapter linux = linux(linuxInner.adapter);
        Path user = Files.createDirectory(tmp.resolve("user"));
        Files.writeString(user.resolve("._x"), "a user's file");
        assertEquals(-ENOTEMPTY, linux.rmdir("/user"));
        assertTrue(Files.exists(user.resolve("._x")));
        Files.delete(user.resolve("._x"));
        assertEquals(0, linux.rmdir("/user"));
        assertTrue(linuxInner.calls.isEmpty(), linuxInner.calls.toString());
    }

    /** A vault keeps no permissions: chmod is accepted and changes nothing in storage, like chown. */
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void chmodChangesNothingInStorage() throws Exception {
        Recorder inner = readWrite();
        FskitAdapter fs = fskit(inner.adapter);
        Path file = Files.writeString(tmp.resolve("a.txt"), "x");
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
        assertEquals(0, fs.chmod("/a.txt", 0, null));
        assertEquals(0, linux(inner.adapter).chmod("/a.txt", 0777, null));
        assertEquals("rw-r--r--", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        assertEquals(-ENOENT, fs.chmod("/missing", 0, null));
        assertEquals(-ENOENT, fs.chmod("/._a.txt", 0, null));
        assertEquals(-EROFS, fskit(inner.adapter, true).chmod("/a.txt", 0, null));
        assertTrue(inner.calls.isEmpty(), "nothing reaches the vault: " + inner.calls);
    }

    /**
     * Names remove protection would refuse are refused when they're made: EINVAL for a name that
     * isn't portable or is reserved, EEXIST for a twin in letter case or full case folding. A
     * case-only rename of the same item and names already in the vault keep working.
     */
    @Test
    void namesThatCantBeRestoredAreRefusedWhenTheyreMade() throws Exception {
        VaultOps vaults = new VaultOps(new MasterkeyFiles(new SecureRandom()));
        Path vaultDir = tmp.resolve("vault");
        vaults.initialize(vaultDir, "adapter names password".toCharArray());
        try (CryptoFileSystem vault = vaults.authenticate(vaultDir, "adapter names password".toCharArray()).fs()) {
            CountingFileSystem view = new CountingFileSystem(vault);
            Path root = view.getPath("/");
            Files.writeString(vault.getPath("/Report.txt"), "report");
            Files.writeString(vault.getPath("/STRASSE"), "street");
            Files.writeString(vault.getPath("/old:name.txt"), "made by another client");
            Recorder inner = readWrite();
            LinuxFuseAdapter fs = new LinuxFuseAdapter(inner.adapter, root, FileNameTranscoder.transcoder(), false);
            for (String bad : List.of("/Meeting 12:08.txt", "/aux.c", "/trailing.", "/trailing ", "/.lockwell-data",
                    "/x.lockwell-tmp-1")) {
                assertEquals(-EINVAL, fs.create(bad, 0644, null), bad);
                assertEquals(-EINVAL, fs.mkdir(bad, 0755), bad);
                assertEquals(-EINVAL, fs.rename("/Report.txt", bad, 0), bad);
            }
            assertEquals(-EEXIST, fs.create("/report.txt", 0644, null));
            assertEquals(-EEXIST, fs.mkdir("/REPORT.TXT", 0755));
            assertEquals(-EEXIST, fs.rename("/old:name.txt", "/report.TXT", 0));
            assertEquals(-EEXIST, fs.create("/Straße", 0644, null), "full case folding");
            assertTrue(inner.calls.isEmpty(), "none of these reach the vault: " + inner.calls);

            assertEquals(0, fs.create("/fine.txt", 0644, null));
            assertEquals(0, fs.rename("/Report.txt", "/REPORT.txt", 0), "a case-only rename of the same item");
            assertEquals(0, fs.rename("/old:name.txt", "/old-name.txt", 0), "a name already in the vault can be fixed");
            assertEquals(0, fs.create("/old:name.txt", 0644, null), "an existing name opens");
            assertEquals(0, fs.rename("/fine.txt", "/Report.txt", 0), "replacing an item by its exact name");
            assertEquals(List.of("create /fine.txt", "rename /Report.txt 0", "rename /old:name.txt 0", "create /old:name.txt",
                    "rename /fine.txt 0"), inner.calls);
            // Through FSKit too, after its own AppleDouble rule.
            FskitAdapter mac = new FskitAdapter(readWrite().adapter, root, FileNameTranscoder.transcoder(), false);
            assertEquals(-EINVAL, mac.create("/a|b", 0644, null));
            assertEquals(-EACCES, mac.create("/._x", 0644, null));
        }
    }

    /**
     * A forced eject ends the FUSE session with files still open, and fuse-nio-adapter's destroy
     * closes them. What was open then is kept, so the unmount can't look clean afterwards.
     */
    @Test
    void destroyKeepsWhatWasOpen() throws Exception {
        CountingFileSystem view = new CountingFileSystem(java.nio.file.FileSystems.getDefault());
        Recorder inner = readWrite();
        FskitAdapter fs = new FskitAdapter(inner.adapter, view.getPath(tmp.toString()), FileNameTranscoder.transcoder(), false);
        assertTrue(fs.supportedOperations().contains(Operation.DESTROY));
        assertEquals(-1, fs.openWhenDestroyed(), "the session hasn't ended");
        try (FileChannel open = FileChannel.open(view.getPath(tmp.resolve("open.txt").toString()), StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE)) {
            fs.destroy();
            assertTrue(open.isOpen());
        }
        assertEquals(1, fs.openWhenDestroyed());
        assertEquals(List.of("destroy"), inner.calls);
    }

    /** The FSKit module list as {@code plutil -convert json} prints it. Anything odd is unknown. */
    @Test
    void theFskitSwitchIsReadFromTheModuleList() {
        assertEquals(java.util.Optional.of(true), MacFuseMount.enabledIn(
                "[\"com.apple.fskit.apfs\",\"io.macfuse.app.fsmodule.macfuse\",\"io.macfuse.app.fsmodule.macfuse-local\"]"));
        assertEquals(java.util.Optional.of(false), MacFuseMount.enabledIn("[\"com.apple.fskit.exfat\",\"io.macfuse.app.fsmodule.macfuse-local\"]"));
        assertEquals(java.util.Optional.of(false), MacFuseMount.enabledIn("[]"));
        for (String odd : List.of("", "{}", "[1]", "[\"a\", {\"b\": 1}]", "not json", "\"io.macfuse.app.fsmodule.macfuse\"")) {
            assertEquals(java.util.Optional.empty(), MacFuseMount.enabledIn(odd), odd);
        }
    }

    @Test
    void flagsSplitLikeFuseNioAdapter() {
        assertEquals(List.of("-ouid=501", "-ogid=20", "-oatomic_o_trunc", "-oumask=0077", "-obackend=fskit"),
                List.copyOf(LockwellFuseMount.splitFlags(" -ouid=501 -ogid=20  -oatomic_o_trunc -oumask=0077 -obackend=fskit")));
        assertEquals(List.of("-ovolname=My Vault", "-r"), List.copyOf(LockwellFuseMount.splitFlags("-ovolname=My Vault -r")));
        assertTrue(LockwellFuseMount.splitFlags("  ").isEmpty());
    }
}
