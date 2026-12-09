package dev.lockwell.worker;

import org.junit.jupiter.api.Test;

import java.text.Normalizer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasswordsAndNamesTest {

    @Test
    void passwordIsNormalisedToNfcAndInputWiped() throws WorkerException {
        String nfd = Normalizer.normalize("café über", Normalizer.Form.NFD);
        char[] raw = nfd.toCharArray();
        char[] prepared = Passwords.prepare(raw);
        assertArrayEquals("café über".toCharArray(), prepared);
        assertArrayEquals(new char[raw.length], raw, "input must be wiped");
        Passwords.wipe(prepared);
        assertArrayEquals(new char[prepared.length], prepared);
    }

    @Test
    void nfcPasswordIsCopiedNotShared() throws WorkerException {
        char[] raw = "already nfc".toCharArray();
        char[] prepared = Passwords.prepare(raw);
        assertArrayEquals("already nfc".toCharArray(), prepared);
        assertArrayEquals(new char[raw.length], raw);
    }

    @Test
    void structuralLimits() throws WorkerException {
        assertEquals(ErrorCode.PROTOCOL, assertThrows(WorkerException.class, () -> Passwords.prepare(new char[0])).code());
        assertThrows(WorkerException.class, () -> Passwords.prepare("a\0b".toCharArray()));
        assertThrows(WorkerException.class, () -> Passwords.prepare("x\ud800y".toCharArray()));
        assertThrows(WorkerException.class, () -> Passwords.prepare("\udc00".toCharArray()));
        char[] max = "a".repeat(1024).toCharArray();
        Passwords.checkStructure(max);
        assertThrows(WorkerException.class, () -> Passwords.checkStructure("a".repeat(1025).toCharArray()));
        // 342 euro signs are 1026 UTF-8 bytes.
        assertThrows(WorkerException.class, () -> Passwords.checkStructure("€".repeat(342).toCharArray()));
        // Surrogate pairs count as 4 bytes: 256 emoji are exactly 1024 bytes.
        Passwords.checkStructure("😀".repeat(256).toCharArray());
    }

    @Test
    void portableNamesAccepted() {
        for (String ok : new String[]{"report.pdf", "with space.txt", "it's here", "“quoted”", "café",
                "日本語", "a".repeat(255), "CONSOLE", "com10", ".hidden", "😀.png",
                // Windows ignores only trailing spaces in a device name, like
                // lockwell_storage::names::check_portable_name. Other white space counts.
                "CON　.txt", "nul ", "AUX .log"}) {
            assertNull(Names.problem(ok), ok);
        }
    }

    /**
     * The console's names: opening a file named {@code CONIN$} or {@code CONOUT$} on Windows can
     * open the console instead. The same list as {@code lockwell_storage::names}.
     */
    @Test
    void consoleNamesAreDeviceNames() {
        for (String bad : new String[]{"CONIN$", "CONOUT$", "conin$", "Conout$.txt", "CONIN$ .log", "conout$.tar.gz"}) {
            assertNotNull(Names.problem(bad), bad);
            assertTrue(Names.isWindowsReserved(bad), bad);
        }
        for (String ok : new String[]{"CONIN", "CONOUT", "CONIN$X", "xCONOUT$", "CONIN$$", "CON$"}) {
            assertNull(Names.problem(ok), ok);
        }
    }

    @Test
    void deviceNamesIgnoreTrailingSpacesOnly() {
        for (String bad : new String[]{"con .txt", "con  .txt", "Lpt1 .x", "NUL .tar.gz"}) {
            assertNotNull(Names.problem(bad), bad);
        }
    }

    @Test
    void nonPortableNamesRejected() {
        for (String bad : new String[]{"", ".", "..", "a/b", "a\\b", "a:b", "a*b", "a?b", "a\"b", "a<b", "a>b", "a|b",
                "tab\there", "trailing.", "trailing ", "CON", "con.txt", "Nul", "COM1", "lpt9.log", "COM¹",
                "a".repeat(256), "é".repeat(128), "x\ud800"}) {
            assertNotNull(Names.problem(bad), bad);
        }
    }

    /** The same cases as {@code volume_names_follow_the_worker_rule} in crates/engine-api/src/engine.rs. */
    @Test
    void volumeNamesFollowTheProtocolRule() throws WorkerException {
        for (String ok : new String[]{"Personal", "Q3 Reports_2024-final", "a", "Café über",
                "हिंदी", "Ⅻ chapter", "x".repeat(32)}) {
            MountOps.checkVolumeName(ok);
        }
        for (String bad : new String[]{"", " leading", ".hidden", "-dash", "trailing ", "trailing.", "a,allow_other",
                "a=b", "a\tb", "a/b", "a\\b", "📁 Fotos", "x".repeat(33)}) {
            assertEquals(ErrorCode.PROTOCOL, assertThrows(WorkerException.class, () -> MountOps.checkVolumeName(bad)).code(), bad);
        }
    }

    @Test
    void collisionKeyFoldsCaseAndNormalisation() {
        assertEquals(Names.collisionKey("Café"), Names.collisionKey(Normalizer.normalize("cAFÉ", Normalizer.Form.NFD)));
        assertTrue(Names.nfc(Normalizer.normalize("é", Normalizer.Form.NFD)).equals("é"));
    }

    /** The same pairs as {@code fold_key_catches_full_case_folding} in crates/storage/src/names.rs. */
    @Test
    void foldKeyCatchesFullCaseFolding() {
        assertEquals(Names.foldKey("Straße"), Names.foldKey("STRASSE"));
        assertEquals(Names.foldKey("ı"), Names.foldKey("i"));
        assertTrue(!Names.collisionKey("ı").equals(Names.collisionKey("i")));
        assertEquals(Names.collisionKey(Names.collisionKey("Ǆ")), Names.collisionKey("Ǆ"), "stable on its own output");
    }

    /** {@code lockwell_core::layout::is_reserved_name}: ASCII letter case only. */
    @Test
    void reservedNamesMatchTheRustRule() {
        for (String reserved : new String[]{".lockwell-data", ".LOCKWELL-DATA", "x.lockwell-retired-1", "a.Lockwell-Restoring-b",
                "z.lockwell-tmp-"}) {
            assertTrue(Names.isReserved(reserved), reserved);
            assertNotNull(Names.newNameProblem(reserved), reserved);
        }
        for (String fine : new String[]{".lockwell-data2", "lockwell-data", "x.lockwell-retired", ".locKwell-data", "report.pdf"}) {
            assertTrue(!Names.isReserved(fine), fine);
        }
        assertNull(Names.newNameProblem("report.pdf"));
        assertNotNull(Names.newNameProblem("Meeting 12:08.txt"));
        assertNotNull(Names.newNameProblem("aux.c"));
    }
}
