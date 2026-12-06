package dev.lockwell.worker;

import java.io.IOException;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.NoSuchFileException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@code auditVault} (protocol section 4.18): checks that a listing of the vault shows every
 * item its storage holds.
 *
 * <p>cryptofs leaves out of a listing, with only a log warning, every item it can't read: a
 * name that doesn't decrypt, a folder whose {@code dir.c9r} is empty or damaged, a folder whose
 * content folder is missing, a long name whose {@code name.c9s} is missing, and a content
 * folder no item points to. Every check built on a listing would then agree with a tree that
 * lacks those items, and deleting the package after a restore would delete them for good. This
 * walk counts the storage itself and compares:
 *
 * <ul>
 * <li>Every {@code .c9r} or {@code .c9s} name in a content folder ({@code d/XX/YYYY...}) is one
 * item, except the folder ID backup {@code dirid.c9r}. The listing must show the same number of
 * items (files, folders and links).</li>
 * <li>Every content folder belongs to one listed folder, and 1 to the vault root. So there are
 * listed folders plus 1 of them.</li>
 * </ul>
 *
 * <p>Any difference is reported as hidden items. A link in the storage counts as hidden too, as
 * cryptofs never makes one. Names without either suffix ({@code desktop.ini}, {@code .DS_Store})
 * and names that start with a dot (AppleDouble files such as {@code ._<name>.c9r}, which cryptofs
 * never lists) aren't vault items and are ignored. Nothing is changed and no file content is read, so the
 * check is cheap next to a listing with hashes.
 */
final class VaultAudit {

    static final String CONTENT_ROOT = "d";
    static final String DIR_ID_BACKUP = "dirid.c9r";

    private final OpContext ctx;

    VaultAudit(OpContext ctx) {
        this.ctx = ctx;
    }

    Map<String, Object> audit(Session s) throws WorkerException {
        if (s.isMounted()) {
            throw new WorkerException(ErrorCode.ITEM_BUSY, "handle is mounted");
        }
        long[] listed = countListed(s.fs.getPath("/"), s.vaultDir);
        long[] stored = countStored(s.vaultDir);
        long listedItems = listed[0];
        long listedFolders = listed[1];
        long storedItems = stored[0];
        long contentFolders = stored[1];
        long links = stored[2];
        long hidden = Math.abs(storedItems - listedItems) + Math.abs(contentFolders - (listedFolders + 1)) + links;
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("listedItems", listedItems);
        result.put("storedItems", storedItems);
        result.put("hiddenItems", hidden);
        return result;
    }

    /** Items and folders a listing of the vault shows, walked without following links. */
    private long[] countListed(Path root, Path probe) throws WorkerException {
        long items = 0;
        long folders = 0;
        Deque<Path> pending = new ArrayDeque<>();
        pending.push(root);
        while (!pending.isEmpty()) {
            ctx.checkCancelled();
            Path dir = pending.pop();
            try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir)) {
                for (Path entry : entries) {
                    items++;
                    BasicFileAttributes attrs = readAttributes(entry, Errors.Step.READ_VAULT, probe);
                    if (attrs.isDirectory() && !attrs.isSymbolicLink()) {
                        folders++;
                        pending.push(entry);
                    }
                }
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.READ_VAULT, probe, "listing a folder");
            } catch (DirectoryIteratorException e) {
                throw Errors.io(e.getCause(), Errors.Step.READ_VAULT, probe, "listing a folder");
            }
        }
        return new long[] {items, folders};
    }

    /** Items, content folders and links in the vault's storage under {@code d/}. */
    private long[] countStored(Path vaultDir) throws WorkerException {
        long items = 0;
        long contentFolders = 0;
        long links = 0;
        Path content = vaultDir.resolve(CONTENT_ROOT);
        for (Path level1 : children(content, vaultDir)) {
            BasicFileAttributes a1 = readAttributes(level1, Errors.Step.READ_VAULT, vaultDir);
            if (a1.isSymbolicLink()) {
                links++;
                continue;
            }
            if (!a1.isDirectory()) {
                continue;
            }
            for (Path level2 : children(level1, vaultDir)) {
                ctx.checkCancelled();
                BasicFileAttributes a2 = readAttributes(level2, Errors.Step.READ_VAULT, vaultDir);
                if (a2.isSymbolicLink()) {
                    links++;
                    continue;
                }
                if (!a2.isDirectory()) {
                    continue;
                }
                contentFolders++;
                for (Path node : children(level2, vaultDir)) {
                    Path fileName = node.getFileName();
                    String name = fileName == null ? "" : fileName.toString();
                    // cryptofs never lists a name that starts with a dot (C9rConflictResolver skips
                    // it), so neither does the count: macOS writes ._<name>.c9r AppleDouble files
                    // next to every item on exFAT, FAT and SMB shares without stream support.
                    if (name.equals(DIR_ID_BACKUP) || name.startsWith(".")) {
                        continue;
                    }
                    if (name.endsWith(".c9r") || name.endsWith(".c9s")) {
                        items++;
                        if (readAttributes(node, Errors.Step.READ_VAULT, vaultDir).isSymbolicLink()) {
                            links++;
                        }
                    }
                }
            }
        }
        return new long[] {items, contentFolders, links};
    }

    private static List<Path> children(Path dir, Path probe) throws WorkerException {
        List<Path> out = new ArrayList<>();
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir)) {
            for (Path entry : entries) {
                out.add(entry);
            }
        } catch (NoSuchFileException e) {
            throw new WorkerException(ErrorCode.PAYLOAD_MISSING, "the vault's content folder is missing");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, probe, "listing the vault's storage");
        } catch (DirectoryIteratorException e) {
            throw Errors.io(e.getCause(), Errors.Step.READ_VAULT, probe, "listing the vault's storage");
        }
        return out;
    }

    private static BasicFileAttributes readAttributes(Path path, Errors.Step step, Path probe) throws WorkerException {
        try {
            return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            throw Errors.io(e, step, probe, "reading attributes");
        }
    }
}
