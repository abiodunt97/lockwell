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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.Normalizer;
import java.util.List;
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
        FuseBuilder builder = Fuse.builder();
        builder.setLibraryPath(LIBRARY.toString());
        FileNameTranscoder names = FileNameTranscoder.transcoder().withFuseNormalization(Normalizer.Form.NFD);
        FuseNioAdapter adapter = new FskitAdapter(
                ReadWriteAdapter.create(builder.errno(), root, FuseNioAdapter.DEFAULT_MAX_FILENAMELENGTH, names, true), readOnly);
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
