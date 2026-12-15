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
import java.util.Optional;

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
 * <li>Every encrypted file has a size that cryptofs can have written ({@link StoredSizes}). A
 * listing shows a file that was cut short at the wrong place as an empty one.</li>
 * </ul>
 *
 * <p>Any difference is reported as hidden items, and so is each file with an impossible size. A
 * link in the storage counts as hidden too, as cryptofs never makes one. Names without either
 * suffix ({@code desktop.ini}, {@code .DS_Store}) and names that start with a dot (AppleDouble
 * files such as {@code ._<name>.c9r}, which cryptofs never lists) aren't vault items and are
 * ignored. Nothing is changed and no file content is read, so the check is cheap next to a
 * listing with hashes. On slow storage it can still take long, so it reports progress like every
 * other walk: everything the 2 walks have looked at so far.
 */
final class VaultAudit {

    static final String CONTENT_ROOT = "d";
    static final String DIR_ID_BACKUP = "dirid.c9r";
    /** The content of a long-named file, in its {@code .c9s} folder. */
    static final String LONG_NAMED_CONTENT = "contents.c9r";

    private final OpContext ctx;
    /** Items and folders both walks looked at so far, for progress. */
    private long seen;

    VaultAudit(OpContext ctx) {
        this.ctx = ctx;
    }

    Map<String, Object> audit(Session s) throws WorkerException {
        if (s.isMounted()) {
            throw new WorkerException(ErrorCode.ITEM_BUSY, "handle is mounted");
        }
        long[] listed = countListed(s.fs.getPath("/"), s.vaultDir);
        long[] stored = countStored(s.vaultDir, s.sizes);
        long listedItems = listed[0];
        long listedFolders = listed[1];
        long storedItems = stored[0];
        long contentFolders = stored[1];
        long links = stored[2];
        long cutShort = stored[3];
        long hidden = Math.abs(storedItems - listedItems) + Math.abs(contentFolders - (listedFolders + 1)) + links + cutShort;
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("listedItems", listedItems);
        result.put("storedItems", storedItems);
        result.put("hiddenItems", hidden);
        return result;
    }

    /**
     * Counts 1 more item or folder looked at. A folder counts when its own turn comes too, so a
     * long row of empty folders isn't silent.
     */
    private void saw() {
        ctx.progress(++seen, 0);
    }

    /** True for a stored item of the vault: what a listing should show 1 entry for. */
    static boolean isItem(Path node) {
        Path fileName = node.getFileName();
        String name = fileName == null ? "" : fileName.toString();
        // cryptofs never lists a name that starts with a dot (C9rConflictResolver skips it), so
        // neither does the count: macOS writes ._<name>.c9r AppleDouble files next to every item
        // on exFAT, FAT and SMB shares without stream support.
        return !name.equals(DIR_ID_BACKUP) && !name.startsWith(".") && (name.endsWith(".c9r") || name.endsWith(".c9s"));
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
            saw();
            try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir)) {
                for (Path entry : entries) {
                    items++;
                    saw();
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

    /** Items, content folders, links and files with an impossible size in the vault's storage under {@code d/}. */
    private long[] countStored(Path vaultDir, StoredSizes sizes) throws WorkerException {
        long items = 0;
        long contentFolders = 0;
        long links = 0;
        long cutShort = 0;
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
                saw();
                for (Path node : children(level2, vaultDir)) {
                    if (!isItem(node)) {
                        continue;
                    }
                    items++;
                    saw();
                    BasicFileAttributes attrs = readAttributes(node, Errors.Step.READ_VAULT, vaultDir);
                    if (attrs.isSymbolicLink()) {
                        links++;
                    } else if (isCutShort(node, attrs, sizes, vaultDir)) {
                        cutShort++;
                    }
                }
            }
        }
        return new long[] {items, contentFolders, links, cutShort};
    }

    /** True if the stored item is an encrypted file whose size can't exist. */
    private static boolean isCutShort(Path node, BasicFileAttributes attrs, StoredSizes sizes, Path probe) throws WorkerException {
        if (attrs.isRegularFile()) {
            return !sizes.possible(attrs.size());
        }
        if (!node.getFileName().toString().endsWith(".c9s")) {
            return false;
        }
        try {
            Optional<BasicFileAttributes> content = Fs.attributes(node.resolve(LONG_NAMED_CONTENT));
            return content.isPresent() && content.get().isRegularFile() && !sizes.possible(content.get().size());
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, probe, "reading attributes");
        }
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
