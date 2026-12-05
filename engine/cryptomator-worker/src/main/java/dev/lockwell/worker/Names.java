package dev.lockwell.worker;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.Locale;
import java.util.Set;

/**
 * Cross-platform name rules. A protected item must open on Windows, macOS and Linux, so every
 * name inside it must be valid on all 3. These are the same rules as
 * {@code lockwell_storage::names::check_portable_name}: not empty, not {@code .} or
 * {@code ..}, no {@code /} or {@code \}, none of {@code < > : " | ? *}, no control characters
 * (U+0000 to U+001F), no trailing dot or space, not a Windows device name (also with
 * superscript digits and any extension, case-insensitive), at most 255 UTF-16 units and 255
 * UTF-8 bytes. The worker also rejects unpaired surrogates, which can't be stored as UTF-8.
 */
final class Names {

    static final int MAX_UNITS = 255;
    private static final String FORBIDDEN = "<>:\"|?*/\\";
    private static final Set<String> RESERVED_BASES = Set.of("CON", "PRN", "AUX", "NUL");

    private Names() {
    }

    /** Returns a short reason if {@code name} isn't portable, else null. Never echoes the name. */
    static String problem(String name) {
        if (name.isEmpty()) {
            return "empty name";
        }
        if (name.equals(".") || name.equals("..")) {
            return "'.' or '..'";
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20) {
                return "control character in a name";
            }
            if (FORBIDDEN.indexOf(c) >= 0) {
                return "a name contains a character that isn't allowed on every platform";
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= name.length() || !Character.isLowSurrogate(name.charAt(i + 1))) {
                    return "a name isn't valid Unicode";
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return "a name isn't valid Unicode";
            }
        }
        char last = name.charAt(name.length() - 1);
        if (last == '.' || last == ' ') {
            return "a name ends with a dot or a space";
        }
        if (isWindowsReserved(name)) {
            return "a name is a reserved Windows device name";
        }
        if (name.length() > MAX_UNITS || name.getBytes(StandardCharsets.UTF_8).length > MAX_UNITS) {
            return "a name is longer than 255 characters";
        }
        return null;
    }

    /**
     * Returns a short reason if {@code name} can't be one component of a reported vault path
     * (protocol section 3: not empty, not {@code .} or {@code ..}, no {@code /}, no character
     * below U+0020), else null. {@code listTree} uses this for vaults made by other clients,
     * where the full portable name rule doesn't apply. Never echoes the name.
     */
    static String reportProblem(String name) {
        if (name.isEmpty() || name.equals(".") || name.equals("..")) {
            return "a name in the vault can't be reported";
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == '/') {
                return "a name in the vault contains a control character or a slash";
            }
        }
        return null;
    }

    static boolean isWindowsReserved(String name) {
        int dot = name.indexOf('.');
        String base = (dot >= 0 ? name.substring(0, dot) : name).toUpperCase(Locale.ROOT);
        // Windows ignores trailing spaces (U+0020 only) in the base name of a device name.
        // String.stripTrailing() would also drop other white space such as U+3000 and refuse
        // names that check_portable_name and Windows accept.
        int end = base.length();
        while (end > 0 && base.charAt(end - 1) == ' ') {
            end--;
        }
        base = base.substring(0, end);
        if (RESERVED_BASES.contains(base)) {
            return true;
        }
        if (base.length() == 4 && (base.startsWith("COM") || base.startsWith("LPT"))) {
            char d = base.charAt(3);
            return (d >= '0' && d <= '9') || d == '¹' || d == '²' || d == '³';
        }
        return false;
    }

    static String nfc(String name) {
        return Normalizer.isNormalized(name, Normalizer.Form.NFC) ? name : Normalizer.normalize(name, Normalizer.Form.NFC);
    }

    /**
     * Key for collision detection inside one directory: NFC, then lowercase. Two names with the
     * same key can't coexist on a case-insensitive or normalising filesystem.
     */
    static String collisionKey(String name) {
        return nfc(name).toLowerCase(Locale.ROOT);
    }
}
