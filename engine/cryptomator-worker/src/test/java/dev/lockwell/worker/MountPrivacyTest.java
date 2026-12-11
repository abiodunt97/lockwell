package dev.lockwell.worker;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The Windows calls that compare a mount's owner with this process's own account by security
 * ID, not by name (protocol section 4.11). A real WinFsp mount isn't needed for them.
 */
@EnabledOnOs(OS.WINDOWS)
class MountPrivacyTest {

    private static final String SID = "S-1-(\\d+)(-\\d+)+";

    @TempDir
    Path tmp;

    @Test
    void securityIdsAreReadWithTheWindowsCalls() throws Exception {
        String me = MountPrivacy.Sids.currentUser();
        assertTrue(me.matches(SID), me);
        assertEquals(me, MountPrivacy.Sids.currentUser(), "the same every time");
        Path file = Files.writeString(tmp.resolve("owned.txt"), "x");
        // A new file belongs to the token's default owner: this account, or the Administrators
        // group in an elevated process such as a CI runner's.
        String owner = MountPrivacy.Sids.owner(file);
        assertTrue(owner.matches(SID), owner);
        assertTrue(MountPrivacy.Sids.owner(tmp).matches(SID));
        assertThrows(IOException.class, () -> MountPrivacy.Sids.owner(tmp.resolve("missing")));
    }

    @Test
    void anOrdinaryFolderGetsAnAnswerWithoutAccountNames() {
        String problem = MountPrivacy.problem(tmp);
        String me = System.getProperty("user.name");
        assertTrue(problem == null || !problem.contains(me), problem);
    }
}
