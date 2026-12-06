package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FuseNioAdapter;
import org.cryptomator.jfuse.api.DirFiller;
import org.cryptomator.jfuse.api.Errno;
import org.cryptomator.jfuse.api.FuseOperations.Operation;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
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
        FskitAdapter fs = new FskitAdapter(inner.adapter);
        assertTrue(fs.supportedOperations().contains(Operation.CHOWN));
        assertEquals(0, fs.chown("/new.txt", 501, 20, null));
        assertTrue(inner.calls.isEmpty(), "nothing reaches the vault");
        // A file system that can't create anything never needs it.
        FskitAdapter noCreate = new FskitAdapter(new Recorder(EnumSet.of(Operation.GET_ATTR)).adapter);
        assertFalse(noCreate.supportedOperations().contains(Operation.CHOWN));
    }

    /** FSKit mounts always serve the read-write adapter. A read-only mount refuses chown like any change. */
    @Test
    void ownersAreRefusedOnAReadOnlyMount() {
        Recorder inner = readWrite();
        FskitAdapter fs = new FskitAdapter(inner.adapter, true);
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
        FskitAdapter fs = new FskitAdapter(inner.adapter);
        assertTrue(fs.supportedOperations().contains(Operation.FLUSH));
        assertEquals(0, fs.flush("/a.txt", null));
        assertEquals(List.of("fsync /a.txt 0"), inner.calls);
        // A file system that can't force anything gets no flush.
        assertFalse(new FskitAdapter(new Recorder(EnumSet.of(Operation.GET_ATTR)).adapter).supportedOperations()
                .contains(Operation.FLUSH));
    }

    /** Linux: the same flush, and renameat2 flags are refused instead of ignored. */
    @Test
    void linuxRefusesRenameFlagsAndForcesOnClose() {
        Recorder inner = readWrite();
        LinuxFuseAdapter fs = new LinuxFuseAdapter(inner.adapter);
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
        FskitAdapter fs = new FskitAdapter(inner.adapter);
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
        assertEquals(0, fs.symlink("/._target-name-is-fine", "/link"));
        assertEquals(List.of("getattr /a.txt", "create /a.txt", "symlink /._target-name-is-fine"), inner.calls);
    }

    @Test
    void listingsLeaveAppleDoubleFilesOut() {
        FskitAdapter fs = new FskitAdapter(readWrite().adapter);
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
        FskitAdapter fs = new FskitAdapter(inner.adapter);
        fs.ioctl("/a", 0, null, null, 0, null);
        fs.flock("/a", null, 0);
        fs.fallocate("/a", 0, 0, 0, null);
        fs.close();
        assertEquals(List.of("ioctl /a", "flock /a", "fallocate /a", "close"), inner.calls);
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
