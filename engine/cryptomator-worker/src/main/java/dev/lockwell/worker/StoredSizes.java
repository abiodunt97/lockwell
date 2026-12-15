package dev.lockwell.worker;

import org.cryptomator.cryptolib.api.Cryptor;
import org.cryptomator.cryptolib.api.CryptorProvider;
import org.cryptomator.cryptolib.api.Masterkey;

import java.security.SecureRandom;

/**
 * Which sizes an encrypted file can have in the storage of a vault, from the vault's cipher
 * combination. cryptofs 2.12.1 writes a header, then full chunks, and a last chunk that holds at
 * least 1 byte. An empty file is the header alone. So a file shorter than its header can't
 * exist, and neither can one with only a chunk's overhead or less after the last full chunk (1
 * to 28 bytes with {@code SIV_GCM}, 1 to 48 with {@code SIV_CTRMAC}).
 *
 * <p>It matters because cryptofs shows a file of the second kind as an empty one, with only a log
 * warning, whatever its full chunks hold. A file that was cut short there would be restored as an
 * empty file without an error.
 */
record StoredSizes(int header, int cleartextChunk, int ciphertextChunk) {

    /** The sizes of a vault with {@code scheme}, as cryptolib gives them. */
    static StoredSizes of(CryptorProvider.Scheme scheme, Masterkey key, SecureRandom csprng) {
        Cryptor cryptor = CryptorProvider.forScheme(scheme).provide(key.copy(), csprng);
        try {
            return new StoredSizes(cryptor.fileHeaderCryptor().headerSize(), cryptor.fileContentCryptor().cleartextChunkSize(),
                    cryptor.fileContentCryptor().ciphertextChunkSize());
        } finally {
            cryptor.destroy();
        }
    }

    /** True if cryptofs can have written an encrypted file of {@code stored} bytes to its end. */
    boolean possible(long stored) {
        long afterFullChunks = (stored - header) % ciphertextChunk;
        return stored >= header && (afterFullChunks == 0 || afterFullChunks > ciphertextChunk - cleartextChunk);
    }
}
