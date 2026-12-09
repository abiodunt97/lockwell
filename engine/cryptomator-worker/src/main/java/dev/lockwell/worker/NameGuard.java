package dev.lockwell.worker;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemException;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.spi.FileSystemProvider;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Refuses new names on a mount that remove protection couldn't restore (protocol section 4.11):
 * a name that isn't portable or that Lockwell reserves ({@link Names#newNameProblem}), and a
 * name that differs from another one in its folder only in letter case or Unicode form
 * ({@link Names#collisionKey}, {@link Names#foldKey}). Remove protection stops with
 * {@code PATH_UNSAFE} on either, so a program gets the error when it makes the name, not the
 * user months later.
 *
 * <p>Only a new name is checked: an item created, or one renamed to a name that isn't there
 * yet. Names already in the vault keep working: they open, change, rename away and delete as
 * before. Replacing an item by its exact name is no new name either.
 *
 * <p>To find twins, a folder is listed once and each of its names is kept as a hash of each of
 * its 2 keys, updated with each change made through the view: about 20 bytes a name, where the
 * names themselves took about 700. A hash that's taken doesn't refuse a name by itself. The
 * folder is listed again, which also brings what's kept up to date, and a twin found there is
 * looked up before the name is refused. So a twin that went away, or 2 names whose hashes
 * happen to match, never refuse a name. At most {@link #MAX_FOLDERS} folders and
 * {@link #MAX_NAMES} names are kept, the least recently used go first. A folder with more
 * names than that isn't checked for twins at all: listing it again and again would stall every
 * program that uses it. Remove protection still refuses twins there, with their names. Nothing
 * this keeps is ever logged.
 *
 * <p>Thread safe. Each folder has its own lock, held from the check through the change, so 2
 * programs can't make twins in 1 folder at the same moment, and a folder that takes long to list
 * holds up only the changes in that folder. A move between 2 folders holds both locks, always
 * taken in path order.
 */
final class NameGuard {

    static final int MAX_FOLDERS = 64;
    static final int MAX_NAMES = 1_000_000;

    /** A name refused by the name rules. The mount answers it with {@code EINVAL}. */
    static final class NameRefusedException extends FileSystemException {
        NameRefusedException(String reason) {
            super("item", null, reason);
        }
    }

    /** One call that may throw {@link IOException}. */
    @FunctionalInterface
    interface IoCall<T> {
        T call() throws IOException;
    }

    /**
     * The names of 1 folder, as how many names have each hash of their keys. Read and changed only
     * by a thread that holds the folder's lock.
     */
    private static final class Folder {
        /** Null for a folder with more names than are kept, which isn't checked. */
        final HashCounts keys;
        /** How many names {@link #keys} holds. Read by other threads to keep the total. */
        volatile int names;

        Folder(HashCounts keys, int names) {
            this.keys = keys;
            this.names = names;
        }

        void add(String nfc) {
            if (keys != null) {
                for (long hash : hashes(nfc)) {
                    keys.add(hash);
                }
                names++;
            }
        }

        void remove(String nfc) {
            if (keys != null) {
                for (long hash : hashes(nfc)) {
                    keys.remove(hash);
                }
                names--;
            }
        }

        /** True if a name other than {@code moved} (or null) may have a key of {@code nfc}. */
        boolean mayHaveTwin(String nfc, String moved) {
            long[] movedHashes = moved == null ? new long[0] : hashes(moved);
            for (long hash : hashes(nfc)) {
                int others = keys.count(hash);
                for (long m : movedHashes) {
                    if (HashCounts.sameSlot(m, hash)) {
                        others--;
                        break;
                    }
                }
                if (others > 0) {
                    return true;
                }
            }
            return false;
        }
    }

    /** A folder's lock. It stays in {@link #locks} while a thread holds it or waits for it. */
    private static final class FolderLock {
        /** Guarded by {@link #locks}. */
        int users;
    }

    private final FileSystemProvider provider;
    /** {@link #MAX_NAMES}, or less in tests. */
    private final int maxNames;
    /** Guarded by itself. In access order, so the least recently used folder comes first. */
    private final LinkedHashMap<Path, Folder> folders = new LinkedHashMap<>(16, 0.75f, true);
    /** Guarded by itself. */
    private final Map<Path, FolderLock> locks = new HashMap<>();

    /** A guard for items of the file system {@code provider} serves (the vault, not the view). */
    NameGuard(FileSystemProvider provider) {
        this(provider, MAX_NAMES);
    }

    /** A guard that keeps at most {@code maxNames} names. For tests. */
    NameGuard(FileSystemProvider provider, int maxNames) {
        this.provider = provider;
        this.maxNames = maxNames;
    }

    /** True when opening with {@code options} may create the file. */
    static boolean creates(Set<? extends OpenOption> options) {
        return options.contains(StandardOpenOption.CREATE) || options.contains(StandardOpenOption.CREATE_NEW);
    }

    /** {@link #creates(Set)} for an output stream, which creates the file when no option is given. */
    static boolean creates(OpenOption... options) {
        return options.length == 0 || creates(Set.of(options));
    }

    /**
     * Checks that {@code target}, a path of the wrapped file system, may get its name.
     * {@code source} is the item a rename moves there, or null. {@link NameRefusedException} for
     * a name the rules refuse, {@link FileAlreadyExistsException} for a twin of a name in the
     * folder.
     */
    void check(Path target, Path source) throws IOException {
        Path to = normal(target);
        Path from = source == null ? null : normal(source);
        if (to.getParent() == null || to.getFileName() == null) {
            return;
        }
        locked(to.getParent(), null, () -> checkLocked(to, from));
    }

    /**
     * Runs {@code change}, which gives {@code target} its name ({@code source} as for
     * {@link #check}), after the check and under the lock of its folder (and of the source's
     * folder), then keeps the new name.
     */
    <T> T creating(Path target, Path source, IoCall<T> change) throws IOException {
        Path to = normal(target);
        Path from = source == null ? null : normal(source);
        if (to.getParent() == null || to.getFileName() == null) {
            return change.call();
        }
        return locked(to.getParent(), from == null ? null : from.getParent(), () -> {
            boolean existed = checkLocked(to, from);
            T result = change.call();
            if (from != null) {
                gone(from);
            }
            forgetUnder(to);
            if (!existed) {
                Folder folder = kept(to.getParent());
                if (folder != null) {
                    folder.add(Names.nfc(to.getFileName().toString()));
                    trim();
                }
            }
            return result;
        });
    }

    /**
     * Runs {@code delete}, which deletes {@code path} and says whether it did, under the lock of its
     * folder, and forgets the name when it's gone.
     */
    boolean removing(Path path, IoCall<Boolean> delete) throws IOException {
        Path item = normal(path);
        if (item.getParent() == null || item.getFileName() == null) {
            return delete.call();
        }
        return locked(item.getParent(), null, () -> {
            boolean deleted = delete.call();
            if (deleted) {
                gone(item);
            }
            return deleted;
        });
    }

    /**
     * True if {@code to} exists, so it's no new name. Else checks it, and throws if it's refused.
     * The caller holds the lock of its folder.
     */
    private boolean checkLocked(Path to, Path from) throws IOException {
        if (exists(to)) {
            return true;
        }
        Path parent = to.getParent();
        String name = Names.nfc(to.getFileName().toString());
        String problem = Names.newNameProblem(name);
        if (problem != null) {
            throw new NameRefusedException(problem);
        }
        String moved = null;
        if (from != null && parent.equals(from.getParent()) && from.getFileName() != null) {
            moved = Names.nfc(from.getFileName().toString());
        }
        try {
            Folder folder = kept(parent);
            if (folder == null) {
                folder = list(parent, null, null);
            }
            if (folder.keys == null || !folder.mayHaveTwin(name, moved)) {
                return false;
            }
            // A hash is taken. A new listing finds the names behind it, and replaces what's kept.
            List<String> twins = new ArrayList<>();
            list(parent, name, twins);
            for (String other : twins) {
                String nfc = Names.nfc(other);
                if (nfc.equals(name) || nfc.equals(moved)) {
                    continue;
                }
                if (exists(parent.resolve(other))) {
                    throw new FileAlreadyExistsException("item", null,
                            "another name in the folder differs only in letter case or Unicode form");
                }
            }
        } catch (FileAlreadyExistsException e) {
            throw e;
        } catch (IOException e) {
            // The change itself then fails or succeeds on its own. A twin made now is still
            // refused, with its name, when the item is restored.
        }
        return false;
    }

    /**
     * Lists {@code dir} and keeps its names. With a {@code name}, adds the names in the folder
     * with a key of it to {@code twins}. The caller holds the folder's lock.
     */
    private Folder list(Path dir, String name, List<String> twins) throws IOException {
        String[] wanted = name == null ? null : new String[]{Names.collisionKey(name), Names.foldKey(name)};
        HashCounts keys = new HashCounts();
        int names = 0;
        try (DirectoryStream<Path> entries = provider.newDirectoryStream(dir, entry -> true)) {
            for (Path entry : entries) {
                Path fileName = entry.getFileName();
                if (fileName == null) {
                    continue;
                }
                if (names == maxNames) {
                    keys = null;
                    break;
                }
                String raw = fileName.toString();
                String nfc = Names.nfc(raw);
                String collision = Names.collisionKey(nfc);
                String fold = Names.foldKey(nfc);
                keys.add(hash(collision));
                if (!fold.equals(collision)) {
                    keys.add(hash(fold));
                }
                names++;
                if (wanted != null && (collision.equals(wanted[0]) || fold.equals(wanted[1]))) {
                    twins.add(raw);
                }
            }
        } catch (java.nio.file.DirectoryIteratorException e) {
            throw e.getCause();
        }
        Folder folder = new Folder(keys, keys == null ? 0 : names);
        synchronized (folders) {
            folders.put(dir, folder);
        }
        trim();
        return folder;
    }

    /** {@code path} was deleted or moved away. The caller holds the lock of its folder. */
    private void gone(Path path) {
        Folder folder = path.getParent() == null ? null : kept(path.getParent());
        if (folder != null && path.getFileName() != null) {
            folder.remove(Names.nfc(path.getFileName().toString()));
        }
        forgetUnder(path);
    }

    /** What's kept for {@code dir}, or null. */
    private Folder kept(Path dir) {
        synchronized (folders) {
            return folders.get(dir);
        }
    }

    /**
     * Forgets the folders at or under {@code dir}: they moved or went away. A thread that holds the
     * lock of one of them may still change what it got, which is then lost: the next check lists
     * the folder again.
     */
    private void forgetUnder(Path dir) {
        synchronized (folders) {
            folders.keySet().removeIf(kept -> kept.startsWith(dir));
        }
    }

    /** Drops the least recently used folders while there are too many folders or names. */
    private void trim() {
        synchronized (folders) {
            long names = 0;
            for (Folder folder : folders.values()) {
                names += folder.names;
            }
            Iterator<Folder> it = folders.values().iterator();
            while ((folders.size() > MAX_FOLDERS || names > maxNames) && it.hasNext()) {
                names -= it.next().names;
                it.remove();
            }
        }
    }

    /**
     * Runs {@code body} holding the lock of folder {@code a} and, unless it's null or the same, of
     * folder {@code b}. 2 locks are taken in path order, so 2 moves between the same 2 folders
     * can't wait for each other.
     */
    private <T> T locked(Path a, Path b, IoCall<T> body) throws IOException {
        if (b == null || b.equals(a)) {
            FolderLock lock = acquire(a);
            try {
                synchronized (lock) {
                    return body.call();
                }
            } finally {
                release(a, lock);
            }
        }
        Path first = a.compareTo(b) < 0 ? a : b;
        Path second = first == a ? b : a;
        FolderLock one = acquire(first);
        FolderLock two = acquire(second);
        try {
            synchronized (one) {
                synchronized (two) {
                    return body.call();
                }
            }
        } finally {
            release(first, one);
            release(second, two);
        }
    }

    private FolderLock acquire(Path dir) {
        synchronized (locks) {
            FolderLock lock = locks.computeIfAbsent(dir, d -> new FolderLock());
            lock.users++;
            return lock;
        }
    }

    private void release(Path dir, FolderLock lock) {
        synchronized (locks) {
            if (--lock.users == 0) {
                locks.remove(dir);
            }
        }
    }

    private boolean exists(Path path) throws IOException {
        return provider.readAttributesIfExists(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS) != null;
    }

    private static Path normal(Path path) {
        return path.toAbsolutePath().normalize();
    }

    /** The hashes of the keys of {@code nfc}, an NFC name: 1, or 2 when its keys differ. */
    private static long[] hashes(String nfc) {
        String collision = Names.collisionKey(nfc);
        String fold = Names.foldKey(nfc);
        return fold.equals(collision) ? new long[]{hash(collision)} : new long[]{hash(collision), hash(fold)};
    }

    /** A 64-bit hash of {@code key}: FNV-1a over its UTF-16 units, then MurmurHash3's finaliser. */
    static long hash(String key) {
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < key.length(); i++) {
            h = (h ^ key.charAt(i)) * 0x100000001b3L;
        }
        h ^= h >>> 33;
        h *= 0xff51afd7ed558ccdL;
        h ^= h >>> 33;
        h *= 0xc4ceb9fe1a85ec53L;
        h ^= h >>> 33;
        return h;
    }

    /** How many folders are kept. For tests. */
    int keptFolders() {
        synchronized (folders) {
            return folders.size();
        }
    }

    /** How many names are kept, over all folders. For tests. */
    long keptNames() {
        synchronized (folders) {
            long names = 0;
            for (Folder folder : folders.values()) {
                names += folder.names;
            }
            return names;
        }
    }

    /**
     * How many names have each hash: an open addressing table of longs, 8 bytes a slot. A slot
     * holds the top 56 bits of a hash and, in the low 8 bits, how many names have it, up to 255.
     * A count that reached 255 stays there, so a hash that's no longer taken may still look taken:
     * that only costs a new listing. Not thread safe.
     */
    static final class HashCounts {
        private static final long COUNT = 0xFFL;
        private long[] slots = new long[16];
        private int used;

        /** The part of {@code hash} a slot keeps. Never 0, which marks an empty slot. */
        private static long tag(long hash) {
            long tag = hash & ~COUNT;
            return tag == 0 ? COUNT + 1 : tag;
        }

        /** True when {@code a} and {@code b} share a slot. */
        static boolean sameSlot(long a, long b) {
            return tag(a) == tag(b);
        }

        private int home(long tag) {
            return (int) (tag >>> 8) & (slots.length - 1);
        }

        /** The slot that holds {@code tag}, or the empty slot where it would go. */
        private int find(long tag) {
            int mask = slots.length - 1;
            for (int i = home(tag); ; i = (i + 1) & mask) {
                long slot = slots[i];
                if (slot == 0 || (slot & ~COUNT) == tag) {
                    return i;
                }
            }
        }

        /** How many names have {@code hash}. */
        int count(long hash) {
            return (int) (slots[find(tag(hash))] & COUNT);
        }

        void add(long hash) {
            long tag = tag(hash);
            int i = find(tag);
            long slot = slots[i];
            if (slot == 0) {
                slots[i] = tag | 1;
                if (++used > slots.length / 4 * 3) {
                    grow();
                }
            } else if ((slot & COUNT) != COUNT) {
                slots[i] = slot + 1;
            }
        }

        void remove(long hash) {
            int i = find(tag(hash));
            long slot = slots[i];
            if (slot == 0 || (slot & COUNT) == COUNT) {
                return;
            }
            if ((slot & COUNT) > 1) {
                slots[i] = slot - 1;
                return;
            }
            // Backward shift deletion (Knuth, volume 3, 6.4, Algorithm R), so no slot is a tombstone.
            int mask = slots.length - 1;
            int hole = i;
            for (int j = (i + 1) & mask; slots[j] != 0; j = (j + 1) & mask) {
                int home = home(slots[j] & ~COUNT);
                boolean stays = hole <= j ? hole < home && home <= j : hole < home || home <= j;
                if (!stays) {
                    slots[hole] = slots[j];
                    hole = j;
                }
            }
            slots[hole] = 0;
            used--;
        }

        /** How many hashes are kept. */
        int size() {
            return used;
        }

        private void grow() {
            long[] old = slots;
            slots = new long[old.length * 2];
            for (long slot : old) {
                if (slot != 0) {
                    slots[find(slot & ~COUNT)] = slot;
                }
            }
        }
    }
}
