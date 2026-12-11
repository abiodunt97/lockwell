package dev.lockwell.worker;

import org.cryptomator.frontend.fuse.FileNameTranscoder;
import org.cryptomator.frontend.fuse.FuseNioAdapter;
import org.cryptomator.frontend.fuse.ReadWriteAdapter;
import org.cryptomator.integrations.mount.Mount;
import org.cryptomator.integrations.mount.MountFailedException;
import org.cryptomator.jfuse.api.Fuse;
import org.cryptomator.jfuse.api.FuseBuilder;
import org.cryptomator.jfuse.api.FuseMountFailedException;

import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * A Linux FUSE mount serving {@link LinuxFuseAdapter}. fuse-nio-adapter's own Linux provider
 * builds its file system inside {@code mount()}, so this does what its
 * {@code LinuxFuseMountBuilder} and {@code LinuxFuseMountedVolume} do (fuse-nio-adapter 7.1.0),
 * with the file system wrapped: the same libfuse 3, names, flags and program name, so the mount
 * looks the same in the mount table, and {@code fusermount3 -u} to unmount.
 */
final class LinuxFuseMount extends LockwellFuseMount {

    /** The longest name fuse-nio-adapter's Linux provider allows. */
    private static final int MAX_FILENAME_LENGTH = 254;
    /** Where distributions install the setuid helper. The search path is the last resort. */
    private static final List<Path> FUSERMOUNT = List.of(Path.of("/usr/bin/fusermount3"), Path.of("/bin/fusermount3"),
            Path.of("/usr/local/bin/fusermount3"));

    private LinuxFuseMount(Fuse fuse, FuseNioAdapter adapter, Path mountPoint) {
        super(fuse, adapter, mountPoint);
    }

    /**
     * Mounts {@code root} at {@code mountPoint}, an existing empty folder. {@code flags} are the
     * mount options as {@code -o...} words. A read-only mount adds {@code -oro}, so the kernel
     * refuses every change with EROFS before it reaches the worker. The view refuses them too,
     * as it does with fuse-nio-adapter's provider, which has no read-only switch.
     */
    static Mount mount(Path root, Path mountPoint, String flags, boolean readOnly) throws MountFailedException {
        Path library = libFuse3().orElseThrow(() -> new MountFailedException("libfuse 3 isn't installed"));
        FuseBuilder builder = Fuse.builder();
        builder.setLibraryPath(library.toString());
        FileNameTranscoder names = FileNameTranscoder.transcoder();
        FuseNioAdapter adapter = new LinuxFuseAdapter(
                ReadWriteAdapter.create(builder.errno(), root, MAX_FILENAME_LENGTH, names, true), root, names, readOnly);
        Fuse fuse = builder.build(adapter);
        Set<String> args = splitFlags(flags);
        if (readOnly) {
            args.add("-oro");
        }
        try {
            fuse.mount("fuse-nio-adapter", mountPoint, args.toArray(String[]::new));
        } catch (FuseMountFailedException | IllegalArgumentException e) {
            closeQuietly(fuse, adapter);
            throw new MountFailedException(e);
        }
        return new LinuxFuseMount(fuse, adapter, mountPoint);
    }

    /**
     * libfuse 3, found the way fuse-nio-adapter's provider finds it (its package-private
     * {@code LinuxFuseUtil.findLibFuse3}: the library the dynamic linker loads for
     * {@code libfuse3.so.3} or {@code .4}). Empty if it isn't installed or can't be looked up.
     */
    @SuppressWarnings("unchecked")
    static Optional<Path> libFuse3() {
        try {
            Class<?> util = Class.forName("org.cryptomator.frontend.fuse.mount.LinuxFuseUtil");
            Method find = util.getDeclaredMethod("findLibFuse3");
            find.setAccessible(true);
            return (Optional<Path>) find.invoke(null);
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            return Optional.empty();
        }
    }

    /** {@code fusermount3 -u} ({@code -uz}, a lazy unmount, when forced) on the mount point's name. */
    @Override
    List<String> unmountCommand(String name, boolean force) {
        String command = FUSERMOUNT.stream().filter(Files::isExecutable).findFirst().map(Path::toString).orElse("fusermount3");
        return force ? List.of(command, "-uz", "--", name) : List.of(command, "-u", "--", name);
    }

    /** fuse-nio-adapter's own test for a mount that's already gone. */
    @Override
    boolean saysNotMounted(String stderr) {
        return stderr.contains("not mounted") || (stderr.contains("entry for") && stderr.contains("not found in"));
    }
}
