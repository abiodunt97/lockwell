package dev.lockwell.worker;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * {@code importFile} and {@code exportFile} (protocol sections 4.14 and 4.15): one regular file
 * into or out of a vault, for protected files. The copy itself is {@link TreeOps#copyOneFile},
 * with the same buffer, hashing, cancellation and progress as the tree operations.
 */
final class FileOps {

    private FileOps() {
    }

    /**
     * Copies the regular local file {@code rawSource} to the new vault path {@code rawDest}.
     * Missing folders on the vault path are created. Nothing is ever overwritten.
     */
    static Map<String, Object> importFile(Session s, String rawSource, String rawDest, OpContext ctx) throws WorkerException {
        if (s.isMounted()) {
            throw new WorkerException(ErrorCode.ITEM_BUSY, "handle is mounted");
        }
        Path source = Fs.absolute(rawSource, "sourceFile");
        List<String> dest = VaultPaths.parse(rawDest, "destPath", true);
        BasicFileAttributes attrs = sourceFile(source);
        ctx.checkCancelled();
        int firstMissing = VaultPaths.existingFolders(s.fs, dest, s.vaultDir);
        Path target = VaultPaths.resolve(s.fs, dest);
        if (firstMissing == dest.size() - 1) {
            try {
                if (Fs.attributes(target).isPresent()) {
                    throw new WorkerException(ErrorCode.DESTINATION_EXISTS, "destPath already exists in the vault");
                }
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.READ_VAULT, s.vaultDir, "checking destPath");
            }
        } else {
            VaultPaths.createFolders(s.fs, dest, firstMissing, s.vaultDir);
        }
        return new TreeOps(ctx).copyOneFile(source, target, rawDest, TreeOps.Times.of(attrs), TreeOps.Direction.IMPORT,
                source.getParent(), s.vaultDir);
    }

    /**
     * Copies the regular vault file {@code rawSrc} to the new local file {@code rawDest}, whose
     * parent must exist. On a failure after {@code rawDest} was created it stays in place for the
     * controller to inspect.
     */
    static Map<String, Object> exportFile(Session s, String rawSrc, String rawDest, OpContext ctx) throws WorkerException {
        List<String> src = VaultPaths.parse(rawSrc, "srcPath", false);
        Path dest = Fs.absolute(rawDest, "destFile");
        VaultOps.requireParentDirectory(dest, "destFile");
        Optional<BasicFileAttributes> found = VaultPaths.item(s.fs, src, s.vaultDir);
        if (found.isEmpty()) {
            throw new WorkerException(ErrorCode.PAYLOAD_MISSING, "srcPath is missing from the vault");
        }
        BasicFileAttributes attrs = found.get();
        if (attrs.isOther() || attrs.isSymbolicLink()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "srcPath is a link");
        }
        if (attrs.isDirectory()) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, "srcPath is a folder");
        }
        if (!attrs.isRegularFile()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "srcPath isn't a regular file");
        }
        Path source = VaultPaths.resolve(s.fs, src);
        return new TreeOps(ctx, s.sizes, false).copyOneFile(source, dest, rawSrc, TreeOps.Times.of(attrs),
                TreeOps.Direction.EXPORT, s.vaultDir, dest.getParent());
    }

    /**
     * The attributes of an import source: a regular file, not a link. Missing or a folder:
     * {@link ErrorCode#INVALID_SELECTION}. A link, junction, reparse point (OneDrive placeholders
     * included) or special file: {@link ErrorCode#PATH_UNSAFE}.
     */
    private static BasicFileAttributes sourceFile(Path source) throws WorkerException {
        Optional<BasicFileAttributes> found;
        try {
            found = Fs.attributes(source);
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_SOURCE, source.getParent(), "checking sourceFile");
        }
        if (found.isEmpty()) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, "sourceFile doesn't exist");
        }
        BasicFileAttributes attrs = found.get();
        if (attrs.isOther() || attrs.isSymbolicLink()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "sourceFile is a link, junction, reparse point or special file");
        }
        if (attrs.isDirectory()) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, "sourceFile is a folder");
        }
        if (!attrs.isRegularFile()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "sourceFile isn't a regular file");
        }
        return attrs;
    }
}
