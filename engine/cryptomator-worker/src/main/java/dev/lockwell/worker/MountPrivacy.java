package dev.lockwell.worker;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.Set;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

/**
 * Checks that a Windows mount is private to the current user (plan section 4.4, threat model
 * T6): the permissions Windows actually reports for the mount root, not the ones Lockwell asked
 * for.
 *
 * <p>WinFsp turns a FUSE file's owner, group and other permission bits into an access control
 * list for the file's owner, the owner's primary group and Everyone. fuse-nio-adapter reports
 * {@code 0555} or more for every item of a vault on Windows, so without a mask every local
 * account could read the unlocked files through the volume's device path, even though only the
 * owner's session sees the drive letter. {@link #UMASK} keeps only the owner's bits. This
 * check then reads the mount root's list and refuses any entry that lets another account
 * read, write, run, delete or change anything. WinFsp gives Everyone a baseline on every item
 * whatever the mask: read its attributes, its access list and its extended attributes. Those
 * are allowed. fuse-nio-adapter turns extended attributes off on Windows, so they show nothing.
 *
 * <p>The owner must be this process's own account, compared by its security ID (the token's
 * user, the account WinFsp maps the mounting user to), not looked up by name: a name can fail to
 * resolve (Microsoft Entra ID accounts) or resolve to another account (a domain user with a
 * local account of the same name).
 *
 * <p>Measured on WinFsp 2.2 with fuse-nio-adapter 7.0.1: without the mask, Everyone could read
 * and run every item on the drive. With it, only the baseline is left.
 */
final class MountPrivacy {

    /** Owner only, for a read-write mount: items show as {@code 0700}. */
    static final String UMASK = "0077";
    /** Owner only, read and list only: items show as {@code 0500}. */
    static final String READ_ONLY_UMASK = "0277";

    /** What an account other than the owner must never be allowed on the mount. */
    private static final Set<AclEntryPermission> CONTENT_RIGHTS = EnumSet.of(
            AclEntryPermission.READ_DATA,
            AclEntryPermission.WRITE_DATA,
            AclEntryPermission.APPEND_DATA,
            AclEntryPermission.EXECUTE,
            AclEntryPermission.DELETE,
            AclEntryPermission.DELETE_CHILD,
            AclEntryPermission.WRITE_ACL,
            AclEntryPermission.WRITE_OWNER,
            AclEntryPermission.WRITE_ATTRIBUTES,
            AclEntryPermission.WRITE_NAMED_ATTRS);

    private MountPrivacy() {
    }

    /**
     * Null when the mount root is private to the current user, else a short reason with no
     * account names in it. Anything that can't be read counts as not private.
     */
    static String problem(Path mountPoint) {
        AclFileAttributeView view = Files.getFileAttributeView(mountPoint, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            return "its permissions can't be read";
        }
        try {
            UserPrincipal owner = view.getOwner();
            if (owner == null || !Sids.owner(mountPoint).equalsIgnoreCase(Sids.currentUser())) {
                return "another account owns it";
            }
            // The owner is this process's account, so its principal is "me".
            UserPrincipal me = owner;
            UserPrincipal system = systemAccount();
            for (AclEntry entry : view.getAcl()) {
                if (entry.type() != AclEntryType.ALLOW || entry.principal().equals(me) || entry.principal().equals(system)) {
                    continue;
                }
                for (AclEntryPermission permission : entry.permissions()) {
                    if (CONTENT_RIGHTS.contains(permission)) {
                        return "another account can open its files";
                    }
                }
            }
            return null;
        } catch (IOException | RuntimeException e) {
            return "its permissions can't be read";
        }
    }

    /**
     * The SYSTEM account, the operating system itself, looked up by its name, which Windows
     * keeps the same in every language. Null if it can't be looked up, so nothing is excused.
     */
    private static UserPrincipal systemAccount() {
        try {
            return FileSystems.getDefault().getUserPrincipalLookupService().lookupPrincipalByName("SYSTEM");
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /**
     * Security IDs (SIDs) in their string form ({@code S-1-5-21-...}), read with the Windows
     * calls themselves: {@code OpenProcessToken} and {@code GetTokenInformation} for this
     * process's account, {@code GetFileSecurityW} and {@code GetSecurityDescriptorOwner} for a
     * file's owner, and {@code ConvertSidToStringSidW}. Windows only: anything that fails is an
     * {@link IOException}.
     */
    static final class Sids {

        private static final int TOKEN_QUERY = 0x0008;
        /** {@code TokenUser} of {@code TOKEN_INFORMATION_CLASS}. */
        private static final int TOKEN_USER = 1;
        private static final int OWNER_SECURITY_INFORMATION = 0x1;
        /** More than any token user or security descriptor owner part needs. */
        private static final int MAX_BUFFER = 64 * 1024;
        /** {@code GetCurrentProcess()}: the pseudo handle -1, which needs no closing. */
        private static final MemorySegment CURRENT_PROCESS = MemorySegment.ofAddress(-1L);

        private Sids() {
        }

        /** The SID of this process's account: the user of its access token. */
        static String currentUser() throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                Calls calls = new Calls(arena);
                MemorySegment tokenOut = arena.allocate(ADDRESS);
                if ((int) calls.openProcessToken.invokeExact(CURRENT_PROCESS, TOKEN_QUERY, tokenOut) == 0) {
                    throw new IOException("this process's access token can't be opened");
                }
                MemorySegment token = tokenOut.get(ADDRESS, 0);
                try {
                    MemorySegment needed = arena.allocate(JAVA_INT);
                    int sized = (int) calls.getTokenInformation.invokeExact(token, TOKEN_USER, MemorySegment.NULL, 0, needed);
                    MemorySegment info = arena.allocate(bufferSize(sized, needed), 8);
                    if ((int) calls.getTokenInformation.invokeExact(token, TOKEN_USER, info, (int) info.byteSize(), needed) == 0) {
                        throw new IOException("this process's account can't be read");
                    }
                    // TOKEN_USER starts with SID_AND_ATTRIBUTES, which starts with the SID pointer.
                    return calls.sidString(info.get(ADDRESS, 0));
                } finally {
                    // invokeExact needs the result taken. A handle that doesn't close changes nothing here.
                    int ignored = (int) calls.closeHandle.invokeExact(token);
                }
            } catch (IOException e) {
                throw e;
            } catch (Throwable t) {
                throw new IOException("this process's account can't be read");
            }
        }

        /** The SID of {@code path}'s owner. */
        static String owner(Path path) throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                Calls calls = new Calls(arena);
                MemorySegment name = arena.allocateFrom(path.toString(), StandardCharsets.UTF_16LE);
                MemorySegment needed = arena.allocate(JAVA_INT);
                int sized = (int) calls.getFileSecurity.invokeExact(name, OWNER_SECURITY_INFORMATION, MemorySegment.NULL, 0, needed);
                MemorySegment descriptor = arena.allocate(bufferSize(sized, needed), 8);
                if ((int) calls.getFileSecurity.invokeExact(name, OWNER_SECURITY_INFORMATION, descriptor,
                        (int) descriptor.byteSize(), needed) == 0) {
                    throw new IOException("the owner can't be read");
                }
                MemorySegment ownerOut = arena.allocate(ADDRESS);
                MemorySegment defaulted = arena.allocate(JAVA_INT);
                if ((int) calls.getSecurityDescriptorOwner.invokeExact(descriptor, ownerOut, defaulted) == 0) {
                    throw new IOException("the owner can't be read");
                }
                MemorySegment owner = ownerOut.get(ADDRESS, 0);
                if (owner.address() == 0) {
                    throw new IOException("the item has no owner");
                }
                return calls.sidString(owner);
            } catch (IOException e) {
                throw e;
            } catch (Throwable t) {
                throw new IOException("the owner can't be read");
            }
        }

        /** The buffer size a sizing call asked for, after it failed as it should. */
        private static long bufferSize(int sizingResult, MemorySegment needed) throws IOException {
            int size = needed.get(JAVA_INT, 0);
            if (sizingResult != 0 || size <= 0 || size > MAX_BUFFER) {
                throw new IOException("unexpected buffer size");
            }
            return size;
        }

        /** The Windows functions, bound for 1 use. */
        private static final class Calls {
            final MethodHandle openProcessToken;
            final MethodHandle getTokenInformation;
            final MethodHandle getFileSecurity;
            final MethodHandle getSecurityDescriptorOwner;
            final MethodHandle convertSidToStringSid;
            final MethodHandle localFree;
            final MethodHandle closeHandle;
            private final Arena arena;

            @SuppressWarnings("restricted")
            Calls(Arena arena) {
                this.arena = arena;
                // Both are known DLLs: Windows loads them from System32 whatever the search path.
                SymbolLookup advapi32 = SymbolLookup.libraryLookup("advapi32", arena);
                SymbolLookup kernel32 = SymbolLookup.libraryLookup("kernel32", arena);
                Linker linker = Linker.nativeLinker();
                openProcessToken = linker.downcallHandle(advapi32.findOrThrow("OpenProcessToken"),
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
                getTokenInformation = linker.downcallHandle(advapi32.findOrThrow("GetTokenInformation"),
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
                getFileSecurity = linker.downcallHandle(advapi32.findOrThrow("GetFileSecurityW"),
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
                getSecurityDescriptorOwner = linker.downcallHandle(advapi32.findOrThrow("GetSecurityDescriptorOwner"),
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
                convertSidToStringSid = linker.downcallHandle(advapi32.findOrThrow("ConvertSidToStringSidW"),
                        FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
                localFree = linker.downcallHandle(kernel32.findOrThrow("LocalFree"), FunctionDescriptor.of(ADDRESS, ADDRESS));
                closeHandle = linker.downcallHandle(kernel32.findOrThrow("CloseHandle"), FunctionDescriptor.of(JAVA_INT, ADDRESS));
            }

            /** {@code ConvertSidToStringSidW} of {@code sid}, with the string it allocates freed again. */
            @SuppressWarnings("restricted")
            String sidString(MemorySegment sid) throws Throwable {
                MemorySegment out = arena.allocate(ADDRESS);
                if ((int) convertSidToStringSid.invokeExact(sid, out) == 0) {
                    throw new IOException("a security ID can't be converted");
                }
                MemorySegment text = out.get(ADDRESS, 0);
                try {
                    // A SID string is at most 184 characters.
                    String value = text.reinterpret(1024).getString(0, StandardCharsets.UTF_16LE);
                    if (!value.startsWith("S-")) {
                        throw new IOException("unexpected security ID");
                    }
                    return value;
                } finally {
                    MemorySegment ignored = (MemorySegment) localFree.invokeExact(text);
                }
            }
        }
    }
}
