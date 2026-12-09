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
 * The device names are {@code CON}, {@code PRN}, {@code AUX}, {@code NUL}, {@code CONIN$},
 * {@code CONOUT$}, and {@code COM} or {@code LPT} with a digit: opening a file of that name on
 * Windows can open the device (the console, for the 2 {@code CON...$} names) instead.
 */
final class Names {

    static final int MAX_UNITS = 255;
    private static final String FORBIDDEN = "<>:\"|?*/\\";
    private static final Set<String> RESERVED_BASES = Set.of("CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$");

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
     * Key for collision detection inside one directory: NFC, lowercase, then NFC again, as
     * {@code lockwell_storage::names::collision_key}. Two names with the same key can't coexist
     * on a case-insensitive or normalising filesystem.
     */
    static String collisionKey(String name) {
        return nfc(nfc(name).toLowerCase(Locale.ROOT));
    }

    /**
     * The wider key of {@code lockwell_storage::names}: NFC, uppercase, lowercase, then NFC
     * again. It also matches names that file systems with full case folding take for one
     * ({@code ß} and {@code ss}, {@code ı} and {@code i}). Lockwell's scan refuses a pair when
     * either key matches.
     */
    static String foldKey(String name) {
        return nfc(nfc(name).toUpperCase(Locale.ROOT).toLowerCase(Locale.ROOT));
    }

    /**
     * True for a name Lockwell keeps for itself, as {@code lockwell_core::layout::is_reserved_name}:
     * {@code .lockwell-data}, or one that holds {@code .lockwell-retired-},
     * {@code .lockwell-restoring-} or {@code .lockwell-tmp-}, ignoring ASCII letter case.
     * Lockwell's scan refuses them at every depth.
     */
    static boolean isReserved(String name) {
        String lower = asciiLowercase(name);
        return lower.equals(".lockwell-data") || lower.contains(".lockwell-retired-")
                || lower.contains(".lockwell-restoring-") || lower.contains(".lockwell-tmp-");
    }

    private static String asciiLowercase(String name) {
        char[] chars = name.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            if (chars[i] >= 'A' && chars[i] <= 'Z') {
                chars[i] = (char) (chars[i] + ('a' - 'A'));
            }
        }
        return new String(chars);
    }

    /**
     * Returns a short reason if an item may not get {@code name}, an NFC name, on a mount, else
     * null: the portable name rule ({@link #problem}) and Lockwell's reserved names. Remove
     * protection refuses both. Never echoes the name.
     */
    static String newNameProblem(String name) {
        String problem = problem(name);
        if (problem != null) {
            return problem;
        }
        return isReserved(name) ? "a name is reserved by Lockwell" : null;
    }
}
