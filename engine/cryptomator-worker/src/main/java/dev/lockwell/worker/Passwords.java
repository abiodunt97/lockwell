package dev.lockwell.worker;

import java.nio.CharBuffer;
import java.text.Normalizer;
import java.util.Arrays;

/**
 * Password checks and Unicode normalisation (protocol section 3).
 *
 * <p>Passwords stay in {@code char[]} and reach cryptolib as a {@link CharBuffer} view, which
 * cryptolib encodes to UTF-8 and wipes. No {@link String} is made from a password unless it
 * isn't already NFC: {@link Normalizer#normalize} only returns a {@code String}, so that one
 * transient copy can't be avoided with JDK APIs. It is copied into a fresh array and dropped.
 */
final class Passwords {

    /** Upper input bound in UTF-8 bytes. Matches {@code lockwell_core::secret::PASSWORD_MAX_BYTES}. */
    static final int MAX_UTF8_BYTES = 1024;

    private Passwords() {
    }

    /**
     * Checks the structural limits that apply to every password and returns its NFC form in a
     * new array. The input array is always wiped, also on failure. The caller owns the result
     * and must wipe it.
     */
    static char[] prepare(char[] raw) throws WorkerException {
        try {
            checkStructure(raw);
            return toNfc(raw);
        } finally {
            Arrays.fill(raw, '\0');
        }
    }

    static void checkStructure(char[] password) throws WorkerException {
        if (password.length == 0) {
            throw WorkerException.protocol("password is empty");
        }
        long utf8 = 0;
        for (int i = 0; i < password.length; i++) {
            char c = password[i];
            if (c == '\0') {
                throw WorkerException.protocol("password contains a NUL character");
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= password.length || !Character.isLowSurrogate(password[i + 1])) {
                    throw WorkerException.protocol("password isn't valid text");
                }
                utf8 += 4;
                i++;
            } else if (Character.isLowSurrogate(c)) {
                throw WorkerException.protocol("password isn't valid text");
            } else if (c < 0x80) {
                utf8 += 1;
            } else if (c < 0x800) {
                utf8 += 2;
            } else {
                utf8 += 3;
            }
        }
        if (utf8 > MAX_UTF8_BYTES) {
            throw WorkerException.protocol("password is longer than " + MAX_UTF8_BYTES + " bytes");
        }
    }

    /** NFC form of {@code password} in a new array. The input isn't modified. */
    static char[] toNfc(char[] password) {
        CharBuffer view = CharBuffer.wrap(password);
        if (Normalizer.isNormalized(view, Normalizer.Form.NFC)) {
            return Arrays.copyOf(password, password.length);
        }
        String normalized = Normalizer.normalize(view, Normalizer.Form.NFC);
        char[] result = new char[normalized.length()];
        normalized.getChars(0, normalized.length(), result, 0);
        return result;
    }

    static CharSequence view(char[] password) {
        return CharBuffer.wrap(password).asReadOnlyBuffer();
    }

    static void wipe(char[]... passwords) {
        for (char[] password : passwords) {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
    }
}
