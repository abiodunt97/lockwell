package dev.lockwell.worker;

import java.io.IOException;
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
            UserPrincipal me = currentUser();
            if (me == null || !me.equals(owner)) {
                return "another account owns it";
            }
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

    private static UserPrincipal currentUser() throws IOException {
        String name = System.getProperty("user.name");
        if (name == null || name.isBlank()) {
            return null;
        }
        return FileSystems.getDefault().getUserPrincipalLookupService().lookupPrincipalByName(name);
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
}
