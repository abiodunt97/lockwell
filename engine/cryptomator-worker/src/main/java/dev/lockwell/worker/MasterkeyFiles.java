package dev.lockwell.worker;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import org.cryptomator.cryptolib.api.InvalidPassphraseException;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.api.MasterkeyLoadingFailedException;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Reads, checks and writes {@code masterkey.cryptomator} files through upstream cryptolib.
 *
 * <p>Before any scrypt run, the file is parsed here with a strict Jackson parser (duplicate
 * keys rejected, trailing data rejected) and its KDF parameters are checked against fixed
 * bounds (protocol section 4.3). The exact same bytes are then handed to cryptolib, so the
 * file can't change between the check and the key derivation.
 */
final class MasterkeyFiles {

    static final String FILE_NAME = "masterkey.cryptomator";
    /** Cryptomator's masterkey file version marker for vault format 8. */
    static final int FORMAT8_FILE_VERSION = 999;
    static final int MIN_SCRYPT_COST = 1 << 14;
    static final int MAX_SCRYPT_COST = 1 << 17;
    static final int MIN_SCRYPT_BLOCK_SIZE = 1;
    static final int MAX_SCRYPT_BLOCK_SIZE = 8;
    static final int MAX_FILE_BYTES = 64 * 1024;
    /** AES key wrap (RFC 3394) of a 32 byte key. */
    private static final int WRAPPED_KEY_BYTES = 40;
    /** The upstream desktop app and cryptofs use an empty pepper. */
    private static final byte[] PEPPER = new byte[0];

    private static final JsonFactory JSON = JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder()
                    .maxNestingDepth(16)
                    .maxNumberLength(32)
                    .maxStringLength(MAX_FILE_BYTES)
                    .build())
            .build();

    private final SecureRandom csprng;
    private final MasterkeyFileAccess access;

    MasterkeyFiles(SecureRandom csprng) {
        this.csprng = csprng;
        this.access = new MasterkeyFileAccess(PEPPER, csprng);
    }

    /** KDF parameters that passed {@link #check}. */
    record KdfParams(int version, int scryptCostParam, int scryptBlockSize) {
    }

    /**
     * Checks a masterkey file before any key derivation. Out of range KDF parameters or an
     * unknown file version give {@link ErrorCode#UNSUPPORTED_FORMAT}. A file that isn't
     * well formed gives {@link ErrorCode#AUTH_FAILED_OR_KEY_METADATA_INVALID} (damaged key file).
     */
    static KdfParams check(byte[] raw) throws WorkerException {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(raw))
                    .toString();
        } catch (CharacterCodingException e) {
            throw damaged();
        }
        Integer version = null;
        Integer cost = null;
        Integer blockSize = null;
        boolean salt = false;
        boolean encKey = false;
        boolean macKey = false;
        boolean versionMac = false;
        try (JsonParser p = JSON.createParser(text)) {
            if (p.nextToken() != JsonToken.START_OBJECT) {
                throw damaged();
            }
            JsonToken token;
            while ((token = p.nextToken()) == JsonToken.FIELD_NAME) {
                String name = p.currentName();
                JsonToken value = p.nextToken();
                switch (name) {
                    case "version" -> version = intValue(p, value);
                    case "scryptCostParam" -> cost = intValue(p, value);
                    case "scryptBlockSize" -> blockSize = intValue(p, value);
                    case "scryptSalt" -> salt = base64Length(p, value) > 0;
                    case "primaryMasterKey" -> encKey = base64Length(p, value) == WRAPPED_KEY_BYTES;
                    case "hmacMasterKey" -> macKey = base64Length(p, value) == WRAPPED_KEY_BYTES;
                    case "versionMac" -> versionMac = base64Length(p, value) > 0;
                    default -> p.skipChildren();
                }
            }
            if (token != JsonToken.END_OBJECT || p.nextToken() != null) {
                throw damaged();
            }
        } catch (IOException e) {
            throw damaged();
        }
        if (version == null) {
            throw damaged();
        }
        if (version != FORMAT8_FILE_VERSION) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "unsupported key file version");
        }
        if (cost == null || blockSize == null) {
            throw damaged();
        }
        if (cost < MIN_SCRYPT_COST || cost > MAX_SCRYPT_COST || Integer.bitCount(cost) != 1) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "key file KDF parameters are out of the supported range");
        }
        if (blockSize < MIN_SCRYPT_BLOCK_SIZE || blockSize > MAX_SCRYPT_BLOCK_SIZE) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "key file KDF parameters are out of the supported range");
        }
        if (!salt || !encKey || !macKey || !versionMac) {
            throw damaged();
        }
        return new KdfParams(version, cost, blockSize);
    }

    private static Integer intValue(JsonParser p, JsonToken value) throws IOException, WorkerException {
        if (value != JsonToken.VALUE_NUMBER_INT || p.getNumberType() != JsonParser.NumberType.INT) {
            throw damaged();
        }
        return p.getIntValue();
    }

    private static int base64Length(JsonParser p, JsonToken value) throws IOException, WorkerException {
        if (value != JsonToken.VALUE_STRING) {
            throw damaged();
        }
        try {
            return Base64.getDecoder().decode(p.getText()).length;
        } catch (IllegalArgumentException e) {
            throw damaged();
        }
    }

    private static WorkerException damaged() {
        return new WorkerException(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, "wrong password or damaged key file");
    }

    /** {@link #check} followed by a cryptolib load of the same bytes. The caller closes the key. */
    Masterkey load(byte[] raw, char[] password) throws WorkerException {
        check(raw);
        try {
            return access.load(new ByteArrayInputStream(raw), Passwords.view(password));
        } catch (InvalidPassphraseException e) {
            throw damaged();
        } catch (MasterkeyLoadingFailedException | IOException | IllegalArgumentException | IllegalStateException e) {
            throw damaged();
        }
    }

    /** True if {@code password} unlocks {@code raw}. Wrong password gives false. Other problems throw. */
    boolean accepts(byte[] raw, char[] password) throws WorkerException {
        check(raw);
        try {
            Masterkey key = access.load(new ByteArrayInputStream(raw), Passwords.view(password));
            key.destroy();
            return true;
        } catch (InvalidPassphraseException e) {
            return false;
        } catch (MasterkeyLoadingFailedException | IOException | IllegalArgumentException | IllegalStateException e) {
            throw damaged();
        }
    }

    /** Serialises a new key file with upstream default scrypt parameters and file version 999. */
    byte[] serialize(Masterkey key, char[] password) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(512);
        access.persist(key, out, Passwords.view(password), FORMAT8_FILE_VERSION);
        return out.toByteArray();
    }

    /** Re-wraps the key in {@code raw} with a new password via upstream {@code changePassphrase}. */
    byte[] changePassword(byte[] raw, char[] oldPassword, char[] newPassword) throws WorkerException {
        check(raw);
        try {
            return access.changePassphrase(raw, Passwords.view(oldPassword), Passwords.view(newPassword));
        } catch (InvalidPassphraseException e) {
            throw damaged();
        } catch (MasterkeyLoadingFailedException | IOException | IllegalArgumentException | IllegalStateException e) {
            throw damaged();
        }
    }

    /** Constant time comparison of two raw keys. */
    static boolean sameKey(Masterkey a, Masterkey b) {
        return MessageDigest.isEqual(a.getEncoded(), b.getEncoded());
    }

    /** Constant time byte comparison. */
    static boolean sameBytes(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required on every Java platform", e);
        }
    }

    SecureRandom csprng() {
        return csprng;
    }
}
