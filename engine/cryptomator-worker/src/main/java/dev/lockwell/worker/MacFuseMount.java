package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FileNameTranscoder;
import org.cryptomator.frontend.fuse.FuseNioAdapter;
import org.cryptomator.frontend.fuse.ReadWriteAdapter;
import org.cryptomator.integrations.mount.Mount;
import org.cryptomator.integrations.mount.MountFailedException;
import org.cryptomator.jfuse.api.Fuse;
import org.cryptomator.jfuse.api.FuseBuilder;
import org.cryptomator.jfuse.api.FuseMountFailedException;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;

import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.text.Normalizer;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

/**
 * A macFUSE mount, through FSKit (macOS 15.4 and later, {@code -obackend=fskit} in the flags) or
 * through the kernel extension before that, serving {@link FskitAdapter}. fuse-nio-adapter's own
 * macFUSE provider builds its file system inside {@code mount()}, so this does what that builder
 * and its {@code MacMountedVolume} do (fuse-nio-adapter 7.x), with the file system wrapped: the
 * same library, name normalisation (NFD) and flags, and {@code umount} to unmount. It's always
 * {@code /sbin/umount}, never one found through the search path. What {@code FskitAdapter} adds
 * for FSKit is harmless with the kernel extension: it hides AppleDouble files as
 * {@code noappledouble} does there, and accepts {@code chown}, which changes nothing in a vault.
 * The library is loaded only after a check that no other account can replace it, or the files of
 * macFUSE's bundle it loads and runs ({@link #trustedLibrary}).
 */
final class MacFuseMount extends LockwellFuseMount {

    /** macFUSE's libfuse 2, the library jfuse's macOS binding uses. */
    static final Path LIBRARY = Path.of("/usr/local/lib/libfuse.2.dylib");
    /** macOS's own unmount command. */
    static final String UMOUNT = "/sbin/umount";
    /** macFUSE's FSKit module, which the user turns on in System Settings once. */
    static final String MODULE = "io.macfuse.app.fsmodule.macfuse";
    /** Where macOS lists the FSKit modules the user turned on. Not a documented interface. */
    static final Path ENABLED_MODULES = Path.of(System.getProperty("user.home"), "Library", "Group Containers",
            "group.com.apple.fskit.settings", "enabledModules.plist");
    private static final int ENABLED_MODULES_LIMIT = 64 * 1024;

    private MacFuseMount(Fuse fuse, FuseNioAdapter adapter, Path mountPoint) {
        super(fuse, adapter, mountPoint);
    }

    /**
     * Mounts {@code root} at {@code mountPoint}, an existing empty folder. {@code flags} are the
     * mount options as {@code -o...} words. Read-only adds {@code -r}, as fuse-nio-adapter does.
     */
    static Mount mount(Path root, Path mountPoint, String flags, boolean readOnly, Optional<String> volumeName)
            throws MountFailedException {
        if (!Files.exists(LIBRARY)) {
            throw new MountFailedException("macFUSE's library isn't installed: " + LIBRARY);
        }
        Path library = trustedLibrary(LIBRARY, BUNDLE_FILES);
        FuseBuilder builder = Fuse.builder();
        builder.setLibraryPath(library.toString());
        FileNameTranscoder names = FileNameTranscoder.transcoder().withFuseNormalization(Normalizer.Form.NFD);
        FuseNioAdapter adapter = new FskitAdapter(
                ReadWriteAdapter.create(builder.errno(), root, FuseNioAdapter.DEFAULT_MAX_FILENAMELENGTH, names, true), root,
                names, readOnly);
        Fuse fuse = builder.build(adapter);
        Set<String> args = splitFlags(flags);
        if (readOnly) {
            args.add("-r");
        }
        volumeName.filter(Predicate.not(String::isBlank)).ifPresent(name -> args.add("-ovolname=" + name));
        try {
            fuse.mount("fuse-nio-adapter", mountPoint, args.toArray(String[]::new));
        } catch (FuseMountFailedException | IllegalArgumentException e) {
            closeQuietly(fuse, adapter);
            throw new MountFailedException(e);
        }
        return new MacFuseMount(fuse, adapter, mountPoint);
    }

    /**
     * Files of macFUSE's bundle that its library loads into the worker (its mount framework) or
     * runs (its mount helper), in macFUSE 5. Each one that exists is checked like the library.
     */
    static final List<Path> BUNDLE_FILES = List.of(
            Path.of("/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/Versions/A/MFMount"),
            Path.of("/Library/Filesystems/macfuse.fs/Contents/Resources/mount_macfuse"));

    /** macFUSE's library can be replaced by an account other than root, this user and the administrators. */
    static final class UntrustedLibraryException extends MountFailedException {
        UntrustedLibraryException(String message) {
            super(message);
        }
    }

    /**
     * Owner, group and permission bits of one file or folder ({@code stat}'s {@code st_mode}), and
     * the names of its owner and group, or null where they aren't known.
     */
    record Owner(int uid, int gid, int mode, String user, String group) {
        Owner(int uid, int gid, int mode) {
            this(uid, gid, mode, null, null);
        }
    }

    /** Group IDs whose members are administrators already: {@code wheel} and {@code admin}. */
    private static final Set<Integer> ADMIN_GROUPS = Set.of(0, 80);
    private static final int GROUP_WRITE = 0020;
    private static final int OTHER_WRITE = 0002;

    /**
     * The library's real path, once nobody but root, this user and the administrators can
     * replace it, or one of {@code bundle} that exists: each file and every folder above it, as
     * named and as links resolve, must belong to root or this user, can't be written by others,
     * and by their group only when that's {@code wheel} or {@code admin}. The worker gets every
     * password, and the library runs inside it. Anything that can't be checked counts as
     * replaceable. The refusal names the item and what an administrator can do about it.
     */
    static Path trustedLibrary(Path library, List<Path> bundle) throws MountFailedException {
        Path real;
        Set<Path> chain = new java.util.LinkedHashSet<>();
        try {
            real = library.toRealPath();
            chain.addAll(checkedPaths(library, real));
            for (Path file : bundle) {
                if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                    chain.addAll(checkedPaths(file, file.toRealPath()));
                }
            }
        } catch (IOException e) {
            throw new MountFailedException("macFUSE's library can't be checked: " + library);
        }
        String problem = untrusted(List.copyOf(chain), MacFuseMount::owner, currentUid());
        if (problem != null) {
            throw new UntrustedLibraryException("Lockwell won't load macFUSE: " + problem);
        }
        return real;
    }

    /** {@code library}, {@code real} and every folder above either, each once. */
    static List<Path> checkedPaths(Path library, Path real) {
        Set<Path> paths = new java.util.LinkedHashSet<>();
        for (Path start : List.of(library.toAbsolutePath(), real)) {
            for (Path p = start; p != null; p = p.getParent()) {
                paths.add(p);
            }
        }
        return List.copyOf(paths);
    }

    /**
     * Null when only root, {@code me} or administrators can change any of {@code chain}, else
     * what's wrong with the first item that fails and the command that puts it right. A Homebrew
     * set up by another account on an Intel Mac owns {@code /usr/local/lib}, for example.
     * {@code stat} reads an item without following a link, and null or an exception means it
     * can't be read.
     */
    static String untrusted(List<Path> chain, java.util.function.Function<Path, Owner> stat, int me) {
        for (Path path : chain) {
            Owner owner;
            try {
                owner = stat.apply(path);
            } catch (RuntimeException e) {
                owner = null;
            }
            if (owner == null) {
                return path + " can't be checked. Reinstall macFUSE";
            }
            if (owner.uid() != 0 && owner.uid() != me) {
                String who = owner.user() != null ? owner.user() : "user ID " + owner.uid();
                return path + " belongs to another account (" + who + "). Fix it with: sudo chown -h root " + path;
            }
            if ((owner.mode() & OTHER_WRITE) != 0) {
                return path + " can be changed by every account. Fix it with: sudo chmod o-w " + path;
            }
            if ((owner.mode() & GROUP_WRITE) != 0 && !ADMIN_GROUPS.contains(owner.gid())) {
                String group = owner.group() != null ? owner.group() : "group ID " + owner.gid();
                return path + " can be changed by its group (" + group + "). Fix it with: sudo chmod g-w " + path;
            }
        }
        return null;
    }

    /** Owner, group and mode of {@code path} itself, or null if they can't be read. */
    private static Owner owner(Path path) {
        try {
            Map<String, Object> attrs = Files.readAttributes(path, "unix:uid,gid,mode,owner,group", LinkOption.NOFOLLOW_LINKS);
            return new Owner((Integer) attrs.get("uid"), (Integer) attrs.get("gid"), (Integer) attrs.get("mode"),
                    principal(attrs.get("owner")), principal(attrs.get("group")));
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /** The name of an owner or group, or null. The JDK gives the number when there's no name. */
    private static String principal(Object principal) {
        return principal instanceof java.nio.file.attribute.UserPrincipal p ? p.getName() : null;
    }

    /** This process's user ID, or -1 (nobody) if it can't be read. */
    @SuppressWarnings("restricted")
    static int currentUid() {
        try {
            Linker linker = Linker.nativeLinker();
            MethodHandle getuid = linker.downcallHandle(linker.defaultLookup().findOrThrow("getuid"),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT));
            return (int) getuid.invokeExact();
        } catch (Throwable e) {
            return -1;
        }
    }

    /**
     * Whether macFUSE's FSKit module is turned on: true, false, or empty when this Mac doesn't
     * say (no list, or one in another shape). Without it a mount waits for the user instead of
     * failing, so a module that's known to be off counts as no provider. Anything unexpected
     * is unknown, and the mount is tried.
     */
    static Optional<Boolean> moduleEnabled() {
        if (!Files.isRegularFile(ENABLED_MODULES)) {
            return Optional.empty();
        }
        try {
            Process plutil = new ProcessBuilder("/usr/bin/plutil", "-convert", "json", "-o", "-", ENABLED_MODULES.toString())
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            byte[] json;
            try (InputStream out = plutil.getInputStream()) {
                json = out.readNBytes(ENABLED_MODULES_LIMIT);
            }
            if (!plutil.waitFor(5, TimeUnit.SECONDS)) {
                plutil.destroyForcibly();
                return Optional.empty();
            }
            return plutil.exitValue() == 0 ? enabledIn(new String(json, StandardCharsets.UTF_8)) : Optional.empty();
        } catch (IOException e) {
            return Optional.empty();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }

    /** {@link #moduleEnabled()} for the list as JSON: an array of module identifiers. */
    static Optional<Boolean> enabledIn(String json) {
        try (JsonParser parser = new JsonFactory().createParser(json)) {
            if (parser.nextToken() != JsonToken.START_ARRAY) {
                return Optional.empty();
            }
            boolean found = false;
            for (JsonToken token = parser.nextToken(); token != JsonToken.END_ARRAY; token = parser.nextToken()) {
                if (token != JsonToken.VALUE_STRING) {
                    return Optional.empty();
                }
                found |= MODULE.equals(parser.getText());
            }
            return Optional.of(found);
        } catch (IOException | RuntimeException e) {
            return Optional.empty();
        }
    }

    /** {@code /sbin/umount} (with {@code -f} when forced) on the mount point's name. */
    @Override
    List<String> unmountCommand(String name, boolean force) {
        return force ? List.of(UMOUNT, "-f", "--", name) : List.of(UMOUNT, "--", name);
    }

    @Override
    boolean saysNotMounted(String stderr) {
        return stderr.contains("not currently mounted");
    }
}
