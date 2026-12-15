package dev.lockwell.worker;

import org.cryptomator.cryptofs.CryptoFileSystem;
import org.cryptomator.cryptofs.CryptoFileSystemProperties;
import org.cryptomator.cryptofs.CryptoFileSystemProvider;
import org.cryptomator.cryptofs.VaultConfig;
import org.cryptomator.cryptofs.VaultConfigLoadException;
import org.cryptomator.cryptofs.VaultKeyInvalidException;
import org.cryptomator.cryptofs.VaultVersionMismatchException;
import org.cryptomator.cryptolib.api.CryptorProvider;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.api.MasterkeyLoader;
import org.cryptomator.cryptolib.api.MasterkeyLoadingFailedException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Vault level operations on top of upstream cryptofs and cryptolib (protocol sections 4.2,
 * 4.3 and 4.8 to 4.10). No encrypted format is parsed or written here: cryptolib reads and
 * writes key files, cryptofs writes the vault config and the encrypted tree. This class only
 * checks KDF bounds first and moves whole key files around with no-replace semantics.
 *
 * <p>The key file has a spare copy next to it ({@link #SPARE_FILE}, protocol section 4.3), because
 * without a key file the right password opens nothing. 2 rules keep it from doing harm:
 *
 * <ul>
 * <li>The spare is only ever written as a copy of the live key file, right after a password opened
 * that file and its key was checked against the vault config.</li>
 * <li>It's deleted before the live key file is replaced by one with another password, so it never
 * opens the vault with a password that was changed. Until the change is finished, the staged file
 * and the backup are the copies that a crash is recovered from.</li>
 * </ul>
 */
final class VaultOps {

    private static final Logger LOG = LoggerFactory.getLogger(VaultOps.class);

    static final String VAULT_CONFIG_FILE = "vault.cryptomator";
    static final int VAULT_FORMAT = 8;
    static final int SHORTENING_THRESHOLD = 220;
    static final int MAX_CONFIG_BYTES = 64 * 1024;
    static final URI KEY_ID = URI.create("masterkeyfile:" + MasterkeyFiles.FILE_NAME);
    static final String NEW_SUFFIX = ".lockwell-new-";
    static final String OLD_SUFFIX = ".lockwell-old-";
    /** The spare copy of the key file. Upstream's own {@code .bkup} names aren't used: Cryptomator writes those. */
    static final String SPARE_FILE = MasterkeyFiles.FILE_NAME + ".lockwell-spare";
    /** A live key file that couldn't be read, kept when the spare took its place. */
    static final String DAMAGED_FILE = MasterkeyFiles.FILE_NAME + ".lockwell-damaged";

    private static final Pattern CANONICAL_UUID =
            Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    private final MasterkeyFiles keys;

    VaultOps(MasterkeyFiles keys) {
        this.keys = keys;
    }

    /**
     * An opened, authenticated vault. The caller owns the filesystem and must close it.
     * {@code keyFile} is the live key file that the password opened. {@code keyFileRestored} says
     * that it was missing or damaged and its spare copy was put back.
     */
    record Opened(CryptoFileSystem fs, String vaultId, StoredSizes sizes, byte[] keyFile, boolean keyFileRestored) {
    }

    // ---------------------------------------------------------------- initialize (4.2)

    String initialize(Path vaultDir, char[] password) throws WorkerException {
        requireParentDirectory(vaultDir, "vaultDir");
        try {
            Files.createDirectory(vaultDir);
        } catch (FileAlreadyExistsException e) {
            throw new WorkerException(ErrorCode.DESTINATION_EXISTS, "vaultDir already exists");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, vaultDir.getParent(), "creating the vault folder");
        }
        Fs.forceDirectoryBestEffort(vaultDir.getParent());
        Path keyFile = vaultDir.resolve(MasterkeyFiles.FILE_NAME);
        Path configFile = vaultDir.resolve(VAULT_CONFIG_FILE);
        try (Masterkey key = Masterkey.generate(keys.csprng())) {
            byte[] keyFileBytes;
            try {
                keyFileBytes = keys.serialize(key, password);
                Fs.writeNewAtomic(keyFile, keyFileBytes);
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.WRITE, vaultDir, "writing the key file");
            }
            // Read the key file back and prove that the password unlocks the same raw key.
            byte[] stored = readKeyFile(vaultDir);
            try (Masterkey reloaded = keys.load(stored, password)) {
                if (!MasterkeyFiles.sameKey(key, reloaded)) {
                    throw new WorkerException(ErrorCode.VERIFICATION_FAILED, "key file read back doesn't match");
                }
            }
            CryptoFileSystemProperties props = CryptoFileSystemProperties.cryptoFileSystemProperties()
                    .withCipherCombo(CryptorProvider.Scheme.SIV_GCM)
                    .withShorteningThreshold(SHORTENING_THRESHOLD)
                    .withKeyLoader(copyingLoader(key))
                    .build();
            try {
                CryptoFileSystemProvider.initialize(vaultDir, props, KEY_ID);
                Fs.forceFile(configFile);
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.WRITE, vaultDir, "initialising the vault");
            } catch (MasterkeyLoadingFailedException e) {
                throw new WorkerException(ErrorCode.INTERNAL, "key loader failed during initialisation");
            }
            Fs.forceDirectoryBestEffort(vaultDir);
            String token = readConfig(vaultDir);
            VaultConfig config = verifyConfig(token, key);
            String vaultId = canonicalVaultId(config.getId());
            writeSpare(vaultDir, stored);
            return vaultId;
        }
    }

    // ---------------------------------------------------------------- authenticate (4.3)

    /**
     * Opens the vault. A live key file that is missing, empty or can't be parsed is replaced by its
     * spare copy first, if that one opens the vault with {@code password}. One that can be parsed
     * is never replaced: when it refuses the password and the spare accepts it, nothing changes and
     * the error says so, because another program may have changed the password.
     */
    Opened authenticate(Path vaultDir, char[] password) throws WorkerException {
        requireVaultDirectory(vaultDir);
        byte[] keyFile;
        boolean restored = false;
        try {
            keyFile = readKeyFile(vaultDir);
            MasterkeyFiles.check(keyFile);
        } catch (WorkerException e) {
            if (e.code() != ErrorCode.PAYLOAD_MISSING && e.code() != ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID) {
                throw e;
            }
            keyFile = restoreFromSpare(vaultDir, password, e);
            restored = true;
        }
        String token = readConfig(vaultDir);
        VaultConfig.UnverifiedVaultConfig unverified = decodeConfig(token);
        try (Masterkey key = loadVaultKey(vaultDir, keyFile, unverified, password)) {
            VaultConfig config = verifyConfig(unverified, key);
            String vaultId = canonicalVaultId(config.getId());
            StoredSizes sizes = StoredSizes.of(config.getCipherCombo(), key, keys.csprng());
            CryptoFileSystemProperties props = CryptoFileSystemProperties.cryptoFileSystemProperties()
                    .withKeyLoader(copyingLoader(key))
                    .build();
            try {
                CryptoFileSystem fs = CryptoFileSystemProvider.newFileSystem(vaultDir, props);
                return new Opened(fs, vaultId, sizes, keyFile, restored);
            } catch (FileSystemAlreadyExistsException e) {
                throw new WorkerException(ErrorCode.ITEM_BUSY, "vault is already open in this worker");
            } catch (MasterkeyLoadingFailedException e) {
                throw new WorkerException(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, "wrong password or damaged key file");
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.READ_VAULT, vaultDir, "opening the vault");
            }
        }
    }

    /**
     * The key of the vault from {@code keyFile}, checked against the vault config. When the key
     * file refuses the password, or holds another vault's key, and the spare copy opens the vault,
     * the error says that. Trying the spare costs a second key derivation, so it's only tried when
     * it differs from the live file.
     */
    private Masterkey loadVaultKey(Path vaultDir, byte[] keyFile, VaultConfig.UnverifiedVaultConfig config, char[] password)
            throws WorkerException {
        try {
            return loadKeyOf(config, keyFile, password);
        } catch (WorkerException e) {
            if (e.code() != ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID) {
                throw e;
            }
            if (!spareOpens(vaultDir, keyFile, config, password)) {
                throw e;
            }
            throw new WorkerException(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID,
                    "the key file doesn't accept this password, but its spare copy does, so the key file is damaged or "
                            + "another program changed it. Nothing was changed. The recovery runbook says how to use the "
                            + "spare copy");
        }
    }

    /** True when the spare copy differs from {@code keyFile} and opens the vault. A spare that can't be read doesn't. */
    private boolean spareOpens(Path vaultDir, byte[] keyFile, VaultConfig.UnverifiedVaultConfig config, char[] password) {
        try {
            Optional<byte[]> spare = readSpare(vaultDir);
            if (spare.isEmpty() || MasterkeyFiles.sameBytes(spare.get(), keyFile)) {
                return false;
            }
            loadKeyOf(config, spare.get(), password).destroy();
            return true;
        } catch (WorkerException e) {
            return false;
        }
    }

    /** The key in {@code keyFile}, which must open with {@code password} and be the key of the vault with {@code config}. */
    private Masterkey loadKeyOf(VaultConfig.UnverifiedVaultConfig config, byte[] keyFile, char[] password) throws WorkerException {
        Masterkey key = keys.load(keyFile, password);
        try {
            verifyConfig(config, key);
            return key;
        } catch (WorkerException | RuntimeException e) {
            key.destroy();
            throw e;
        }
    }

    // ---------------------------------------------------------------- spare key file (4.3)

    static Path spareFile(Path vaultDir) {
        return vaultDir.resolve(SPARE_FILE);
    }

    private static Path damagedFile(Path vaultDir) {
        return vaultDir.resolve(DAMAGED_FILE);
    }

    /**
     * Puts the spare copy back as the live key file, which is missing or damaged ({@code why}), if
     * it opens the vault with {@code password}. Without a spare that can be read: {@code why}. A
     * spare that refuses the password: {@link ErrorCode#AUTH_FAILED_OR_KEY_METADATA_INVALID}, as
     * for any wrong password. Nothing changes in either case.
     *
     * <p>A damaged live key file is kept as {@link #DAMAGED_FILE}. The spare stays, so a stop
     * at any point leaves it for the next try.
     */
    private byte[] restoreFromSpare(Path vaultDir, char[] password, WorkerException why) throws WorkerException {
        Optional<byte[]> spare;
        try {
            spare = readSpare(vaultDir);
            if (spare.isPresent()) {
                MasterkeyFiles.check(spare.get());
            }
        } catch (WorkerException e) {
            throw why;
        }
        if (spare.isEmpty()) {
            throw why;
        }
        loadKeyOf(decodeConfig(readConfig(vaultDir)), spare.get(), password).destroy();
        Path live = vaultDir.resolve(MasterkeyFiles.FILE_NAME);
        try {
            Optional<BasicFileAttributes> attrs = Fs.attributes(live);
            if (attrs.isPresent() && attrs.get().size() == 0) {
                Files.delete(live);
            } else if (attrs.isPresent()) {
                // An older damaged copy is replaced: the vault has opened with a good key file since.
                Files.move(live, damagedFile(vaultDir), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, vaultDir, "putting the damaged key file aside");
        }
        byte[] restored = restoreLiveKeyFile(vaultDir, spare.get());
        LOG.warn("The key file was missing or damaged. Its spare copy was put back");
        return restored;
    }

    /** The spare copy's bytes, or empty when there's none that could be a key file. */
    private static Optional<byte[]> readSpare(Path vaultDir) throws WorkerException {
        try {
            return Fs.readSmallFile(spareFile(vaultDir), MasterkeyFiles.MAX_FILE_BYTES);
        } catch (Fs.TooLargeException | Fs.NotRegularFileException e) {
            return Optional.empty();
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, vaultDir, "reading the spare key file");
        }
    }

    /**
     * Makes the spare a copy of {@code live}, the bytes of the live key file, which the caller has
     * just opened with its password and checked against the vault config. An older spare is
     * deleted first. Written as every key file is ({@link Fs#writeNewAtomic}) and read back.
     */
    private static void writeSpare(Path vaultDir, byte[] live) throws WorkerException {
        Optional<byte[]> present = readSpare(vaultDir);
        if (present.isPresent() && MasterkeyFiles.sameBytes(present.get(), live)) {
            return;
        }
        deleteSpare(vaultDir);
        try {
            Fs.writeNewAtomic(spareFile(vaultDir), live);
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, vaultDir, "writing the spare key file");
        }
        Fs.forceDirectoryBestEffort(vaultDir);
        Optional<byte[]> back = readSpare(vaultDir);
        if (back.isEmpty() || !MasterkeyFiles.sameBytes(back.get(), live)) {
            throw new WorkerException(ErrorCode.VERIFICATION_FAILED, "the spare key file doesn't read back the same");
        }
    }

    /** Deletes the spare and what a stopped write of it left. Each would open the vault with its password. */
    private static void deleteSpare(Path vaultDir) throws WorkerException {
        Path spare = spareFile(vaultDir);
        deleteIfExists(spare.resolveSibling(SPARE_FILE + Fs.TEMP_SUFFIX), vaultDir, "deleting a temporary key file");
        deleteIfExists(spare, vaultDir, "deleting the spare key file");
        Fs.forceDirectoryBestEffort(vaultDir);
    }

    /**
     * Writes the spare when it's missing or differs from the live key file, for a vault made before
     * there was one, or whose password another program changed. Only when the live key file still
     * is the one this session's password opened. Best effort: the vault works without it, so
     * nothing here fails the request.
     */
    static void refreshSpareBestEffort(Session s) {
        try {
            if (s.checkedKeyFile != null && MasterkeyFiles.sameBytes(readKeyFile(s.vaultDir), s.checkedKeyFile)) {
                writeSpare(s.vaultDir, s.checkedKeyFile);
            }
        } catch (WorkerException e) {
            LOG.warn("The spare key file couldn't be written ({})", e.code());
        }
    }

    // ---------------------------------------------------------------- rewrap (4.8 to 4.10)

    void rewrapStage(Path vaultDir, String operationId, char[] oldPassword, char[] newPassword) throws WorkerException {
        requireVaultDirectory(vaultDir);
        byte[] live = readKeyFile(vaultDir);
        Path staged = stagedFile(vaultDir, operationId);
        try (Masterkey oldKey = keys.load(live, oldPassword)) {
            // The key must belong to this vault: its config signature must verify.
            verifyConfig(readConfig(vaultDir), oldKey);
            byte[] rewrapped = keys.changePassword(live, oldPassword, newPassword);
            MasterkeyFiles.check(rewrapped);
            try {
                Fs.writeNewAtomic(staged, rewrapped);
            } catch (FileAlreadyExistsException e) {
                throw new WorkerException(ErrorCode.DESTINATION_EXISTS, "a staged key file for this operation already exists");
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.WRITE, vaultDir, "writing the staged key file");
            }
            Fs.forceDirectoryBestEffort(vaultDir);
            byte[] readBack = readRequired(staged, "staged key file");
            try (Masterkey newKey = keys.load(readBack, newPassword)) {
                if (!MasterkeyFiles.sameKey(oldKey, newKey)) {
                    throw new WorkerException(ErrorCode.VERIFICATION_FAILED, "staged key file doesn't hold the same key");
                }
            }
        }
    }

    void rewrapCommit(Path vaultDir, String operationId, char[] newPassword) throws WorkerException {
        requireVaultDirectory(vaultDir);
        Path live = vaultDir.resolve(MasterkeyFiles.FILE_NAME);
        Path staged = stagedFile(vaultDir, operationId);
        Path backup = backupFile(vaultDir, operationId);
        Optional<byte[]> stagedBytes = readOptional(staged, "staged key file");
        if (stagedBytes.isEmpty()) {
            // Idempotent retry: the move already happened if the backup exists and the live
            // file accepts the new password.
            if (readOptional(backup, "key file backup").isPresent()
                    && keys.accepts(readKeyFile(vaultDir), newPassword)) {
                verifyLiveKeyBelongsToVault(vaultDir, newPassword);
                return;
            }
            throw new WorkerException(ErrorCode.RECOVERY_REQUIRED, "no staged key file for this operation");
        }
        // The staged file must unlock with the new password and belong to this vault.
        try (Masterkey stagedKey = keys.load(stagedBytes.get(), newPassword)) {
            verifyConfig(readConfig(vaultDir), stagedKey);
        }
        byte[] liveBytes = readKeyFile(vaultDir);
        Optional<byte[]> existingBackup = readOptional(backup, "key file backup");
        if (existingBackup.isPresent()) {
            if (!MasterkeyFiles.sameBytes(existingBackup.get(), liveBytes)) {
                throw new WorkerException(ErrorCode.RECOVERY_REQUIRED, "key file backup doesn't match the live key file");
            }
        } else {
            try {
                Fs.writeNewAtomic(backup, liveBytes);
            } catch (FileAlreadyExistsException e) {
                throw new WorkerException(ErrorCode.RECOVERY_REQUIRED, "key file backup appeared during the operation");
            } catch (IOException e) {
                throw Errors.io(e, Errors.Step.WRITE, vaultDir, "writing the key file backup");
            }
            byte[] backupReadBack = readRequired(backup, "key file backup");
            if (!MasterkeyFiles.sameBytes(backupReadBack, liveBytes)) {
                throw new WorkerException(ErrorCode.VERIFICATION_FAILED, "key file backup read back doesn't match");
            }
            Fs.forceDirectoryBestEffort(vaultDir);
        }
        // The spare opens the vault with the password that is about to be replaced, so it goes
        // first. From here to the end of the finish there's none: the staged file and the backup
        // are the copies a stop is recovered from.
        deleteSpare(vaultDir);
        try {
            // ATOMIC_MOVE makes Files.move ignore every other option. Replacing an existing
            // target is the platform's rename semantics (MoveFileEx with replace on Windows,
            // rename(2) on Linux and macOS). REPLACE_EXISTING states the intent.
            Files.move(staged, live, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FS, "storage doesn't support atomic replace");
        } catch (IOException e) {
            throw afterFailedMove(e, vaultDir, staged, live, liveBytes, newPassword);
        }
        Fs.forceDirectoryBestEffort(vaultDir);
        byte[] committed;
        try {
            committed = readKeyFile(vaultDir);
        } catch (WorkerException e) {
            throw new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, "live key file can't be read back after replace");
        }
        boolean accepted;
        try {
            accepted = keys.accepts(committed, newPassword);
        } catch (WorkerException e) {
            throw new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, "live key file is unreadable after replace");
        }
        if (!accepted) {
            throw new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, "live key file doesn't accept the new password after replace");
        }
    }

    /**
     * Decides what a failed move means by looking at the files, not at the exception. Nothing
     * replaced: the original error. Replaced after all: success is impossible to report from
     * here, so the caller gets {@link ErrorCode#WRITE_OUTCOME_UNKNOWN} unless the evidence is clear.
     */
    private WorkerException afterFailedMove(IOException e, Path vaultDir, Path staged, Path live,
                                            byte[] liveBefore, char[] newPassword) {
        try {
            Optional<byte[]> stagedNow = readOptional(staged, "staged key file");
            Optional<byte[]> liveNow = readOptional(live, "live key file");
            if (stagedNow.isPresent() && liveNow.isPresent() && MasterkeyFiles.sameBytes(liveNow.get(), liveBefore)) {
                WorkerException mapped = Errors.io(e, Errors.Step.WRITE, vaultDir, "replacing the key file");
                if (mapped.code() == ErrorCode.WRITE_OUTCOME_UNKNOWN) {
                    return new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, "replacing the key file failed, nothing was replaced");
                }
                return mapped;
            }
        } catch (WorkerException ignored) {
            // Can't inspect: the outcome is unknown.
        }
        return new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, "key file replace failed with an unknown outcome");
    }

    /**
     * Finishes a change whose commit happened, as its own key files show: a staged file that
     * differs from the live one, or a backup equal to it, means the live key file was never
     * replaced, so the answer is {@link ErrorCode#RECOVERY_REQUIRED} and nothing changes. Which
     * password opens the live file never decides that: the 2 passwords may have been entered
     * the other way round.
     *
     * <p>With no live key file, only a staged file without a backup can take its place (the
     * replace consumed nothing else): a copy of it is written to the live name first, once it has
     * opened the vault with the new password. A backup means the replace never finished, so the
     * change is aborted instead ({@link #rewrapAbort}).
     *
     * <p>At the end the spare copy is written for the new password. A finish that stops before
     * that can be run again.
     */
    boolean rewrapFinish(Path vaultDir, String operationId, char[] newPassword, char[] oldPassword) throws WorkerException {
        requireVaultDirectory(vaultDir);
        Optional<byte[]> stagedBytes = readOptional(stagedFile(vaultDir, operationId), "staged key file");
        Optional<byte[]> backupBytes = readOptional(backupFile(vaultDir, operationId), "key file backup");
        Optional<byte[]> liveBytes = readOptional(vaultDir.resolve(MasterkeyFiles.FILE_NAME), "key file");
        if (liveBytes.isEmpty()) {
            if (stagedBytes.isEmpty() || backupBytes.isPresent()) {
                throw new WorkerException(ErrorCode.RECOVERY_REQUIRED,
                        "the live key file is missing and the password change wasn't committed");
            }
            loadKeyOf(decodeConfig(readConfig(vaultDir)), stagedBytes.get(), newPassword).destroy();
            // A spare that is still there has the old password. The staged file was just checked.
            deleteSpare(vaultDir);
            liveBytes = Optional.of(restoreLiveKeyFile(vaultDir, stagedBytes.get()));
        }
        byte[] live = liveBytes.get();
        if ((stagedBytes.isPresent() && !MasterkeyFiles.sameBytes(stagedBytes.get(), live))
                || (backupBytes.isPresent() && MasterkeyFiles.sameBytes(backupBytes.get(), live))) {
            throw new WorkerException(ErrorCode.RECOVERY_REQUIRED,
                    "the password change wasn't committed: its key files show the live key file was never replaced");
        }
        if (!keys.accepts(live, newPassword)) {
            throw new WorkerException(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, "live key file doesn't accept the new password");
        }
        if (keys.accepts(live, oldPassword)) {
            throw new WorkerException(ErrorCode.VERIFICATION_FAILED, "live key file still accepts the old password");
        }
        verifyLiveKeyBelongsToVault(vaultDir, newPassword);
        deleteIfExists(backupFile(vaultDir, operationId), vaultDir, "deleting the key file backup");
        deleteIfExists(stagedFile(vaultDir, operationId), vaultDir, "deleting the staged key file");
        deleteLeftoverKeyFiles(vaultDir);
        Fs.forceDirectoryBestEffort(vaultDir);
        writeSpare(vaultDir, live);
        return true;
    }

    /**
     * Deletes every key file an earlier password change left next to the live one: backups and
     * staged files of other operations, and temporary files of interrupted writes. Run once the
     * live key file is verified with the new password. They all hold the same key as the live
     * file, wrapped with an older password, so they're never needed to read the vault, and each
     * one would still open it with that older password. A damaged key file that the spare once
     * replaced goes too: repaired by hand, it would do the same. Only regular files with those
     * exact names are touched. A link is never followed.
     */
    private static void deleteLeftoverKeyFiles(Path vaultDir) throws WorkerException {
        String prefix = MasterkeyFiles.FILE_NAME;
        try (java.nio.file.DirectoryStream<Path> entries = Files.newDirectoryStream(vaultDir)) {
            for (Path entry : entries) {
                Path fileName = entry.getFileName();
                if (fileName == null
                        || !(isLeftoverKeyFile(fileName.toString(), prefix) || fileName.toString().equals(DAMAGED_FILE))) {
                    continue;
                }
                Optional<BasicFileAttributes> attrs = Fs.attributes(entry);
                if (attrs.isPresent() && Fs.isRealFile(attrs.get())) {
                    deleteIfExists(entry, vaultDir, "deleting an old key file");
                }
            }
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, vaultDir, "looking for old key files");
        } catch (java.nio.file.DirectoryIteratorException e) {
            throw Errors.io(e.getCause(), Errors.Step.WRITE, vaultDir, "looking for old key files");
        }
    }

    /** {@code masterkey.cryptomator.lockwell-old-<uuid>} or {@code -new-<uuid>}, with or without the temp suffix. */
    static boolean isLeftoverKeyFile(String name, String prefix) {
        String rest;
        if (name.startsWith(prefix + OLD_SUFFIX)) {
            rest = name.substring((prefix + OLD_SUFFIX).length());
        } else if (name.startsWith(prefix + NEW_SUFFIX)) {
            rest = name.substring((prefix + NEW_SUFFIX).length());
        } else {
            return false;
        }
        if (rest.endsWith(Fs.TEMP_SUFFIX)) {
            rest = rest.substring(0, rest.length() - Fs.TEMP_SUFFIX.length());
        }
        return CANONICAL_UUID.matcher(rest).matches();
    }

    /**
     * Removes the files of an operation whose commit didn't happen: the staged file, the
     * backup and their temporary files. A backup that differs from the live key file is
     * evidence that the commit did happen, so the answer is {@link ErrorCode#RECOVERY_REQUIRED},
     * also when no staged file is left (the commit moved it), and nothing is deleted. Success
     * therefore never hides a password change that took effect, as long as the backup exists
     * (rewrapFinish deletes it).
     *
     * <p>A backup is only deleted when it has exactly the live file's bytes, so nothing is lost.
     * Leaving it would keep a second copy of the key that opens with the same password for as
     * long as the vault exists, also after a later password change.
     *
     * <p>A replace that isn't crash-safe (FAT, exFAT, some SMB servers) can leave no live key
     * file. The backup is the live file as it was before the change, so a copy of it is written
     * to the live name first, and the abort goes on from there. Without a backup the staged
     * file may be the only key file left: nothing is deleted. A staged file with the live
     * file's bytes is the committed one, left behind by such a replace: also refused.
     *
     * <p>A live key file that can't be parsed opens nothing, so the staged file or the spare may be
     * the only one that does: also refused. A spare that differs from a live key file that can is
     * deleted. No step of a change leaves one, so another program changed the live file, and the
     * client has just opened the vault with it. The next read-write mount writes a new spare.
     */
    void rewrapAbort(Path vaultDir, String operationId) throws WorkerException {
        requireVaultDirectory(vaultDir);
        Path staged = stagedFile(vaultDir, operationId);
        Path backupPath = backupFile(vaultDir, operationId);
        Optional<byte[]> stagedBytes = readOptional(staged, "staged key file");
        Optional<byte[]> backup = readOptional(backupPath, "key file backup");
        Optional<byte[]> liveBytes = readOptional(vaultDir.resolve(MasterkeyFiles.FILE_NAME), "key file");
        if (liveBytes.isEmpty()) {
            if (backup.isEmpty()) {
                throw new WorkerException(ErrorCode.RECOVERY_REQUIRED,
                        "the live key file is missing and there's no backup to put back, so the staged key file was kept");
            }
            liveBytes = Optional.of(restoreLiveKeyFile(vaultDir, backup.get()));
        }
        byte[] live = liveBytes.get();
        if (backup.isPresent() && !MasterkeyFiles.sameBytes(live, backup.get())) {
            throw new WorkerException(ErrorCode.RECOVERY_REQUIRED, stagedBytes.isPresent()
                    ? "live key file differs from the backup, staged file kept"
                    : "the password change was already committed");
        }
        if (stagedBytes.isPresent() && MasterkeyFiles.sameBytes(live, stagedBytes.get())) {
            throw new WorkerException(ErrorCode.RECOVERY_REQUIRED,
                    "the staged key file is already the live one: the password change was committed");
        }
        try {
            MasterkeyFiles.check(live);
        } catch (WorkerException e) {
            throw new WorkerException(ErrorCode.RECOVERY_REQUIRED, "the live key file is damaged, so every other key file was kept");
        }
        deleteIfExists(staged, vaultDir, "deleting the staged key file");
        deleteIfExists(backupPath, vaultDir, "deleting the key file backup");
        deleteIfExists(staged.resolveSibling(staged.getFileName() + Fs.TEMP_SUFFIX), vaultDir,
                "deleting a temporary key file");
        deleteIfExists(backupPath.resolveSibling(backupPath.getFileName() + Fs.TEMP_SUFFIX), vaultDir,
                "deleting a temporary key file");
        Optional<byte[]> spare = readSpare(vaultDir);
        if (spare.isPresent() && !MasterkeyFiles.sameBytes(spare.get(), live)) {
            deleteSpare(vaultDir);
        }
        Fs.forceDirectoryBestEffort(vaultDir);
    }

    /**
     * Which key files of a password change exist, and how each compares with the live key
     * file byte for byte: {@code missing}, {@code sameAsLive} or {@code differs} ({@code differs}
     * too when there's no live file). Recovery decides from this whether the commit happened.
     * Reads only, needs no password, and unwraps no key.
     */
    Map<String, Object> rewrapStatus(Path vaultDir, String operationId) throws WorkerException {
        requireVaultDirectory(vaultDir);
        Optional<byte[]> live = readOptional(vaultDir.resolve(MasterkeyFiles.FILE_NAME), "key file");
        Optional<byte[]> staged = readOptional(stagedFile(vaultDir, operationId), "staged key file");
        Optional<byte[]> backup = readOptional(backupFile(vaultDir, operationId), "key file backup");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("live", live.isPresent());
        result.put("staged", keyFileState(staged, live));
        result.put("backup", keyFileState(backup, live));
        return result;
    }

    private static String keyFileState(Optional<byte[]> file, Optional<byte[]> live) {
        if (file.isEmpty()) {
            return "missing";
        }
        return live.isPresent() && MasterkeyFiles.sameBytes(file.get(), live.get()) ? "sameAsLive" : "differs";
    }

    /**
     * Writes a copy of {@code bytes} (a staged or backup key file of a change, or the spare) as the
     * live key file, which is missing, and reads it back. Written as every key file is: temporary
     * file, forced, renamed without replacing anything. The source file stays until the change is
     * finished or aborted, and the spare stays anyway, so there's never a moment with no key file.
     */
    private static byte[] restoreLiveKeyFile(Path vaultDir, byte[] bytes) throws WorkerException {
        MasterkeyFiles.check(bytes);
        Path live = vaultDir.resolve(MasterkeyFiles.FILE_NAME);
        try {
            Fs.writeNewAtomic(live, bytes);
        } catch (FileAlreadyExistsException e) {
            throw new WorkerException(ErrorCode.RECOVERY_REQUIRED, "a live key file appeared while it was being put back");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, vaultDir, "putting the live key file back");
        }
        Fs.forceDirectoryBestEffort(vaultDir);
        byte[] back = readRequired(live, "key file");
        if (!MasterkeyFiles.sameBytes(back, bytes)) {
            throw new WorkerException(ErrorCode.VERIFICATION_FAILED, "the key file put back doesn't read back the same");
        }
        return back;
    }

    // ---------------------------------------------------------------- helpers

    static void requireOperationId(String operationId) throws WorkerException {
        if (!CANONICAL_UUID.matcher(operationId).matches()) {
            throw WorkerException.protocol("operationId must be a canonical lowercase UUID");
        }
    }

    static Path stagedFile(Path vaultDir, String operationId) {
        return vaultDir.resolve(MasterkeyFiles.FILE_NAME + NEW_SUFFIX + operationId);
    }

    static Path backupFile(Path vaultDir, String operationId) {
        return vaultDir.resolve(MasterkeyFiles.FILE_NAME + OLD_SUFFIX + operationId);
    }

    private void verifyLiveKeyBelongsToVault(Path vaultDir, char[] password) throws WorkerException {
        try (Masterkey key = keys.load(readKeyFile(vaultDir), password)) {
            verifyConfig(readConfig(vaultDir), key);
        }
    }

    /** A loader that hands cryptofs a copy of {@code key} for the expected key ID only. */
    private static MasterkeyLoader copyingLoader(Masterkey key) {
        return keyId -> {
            if (!KEY_ID.equals(keyId)) {
                throw new MasterkeyLoadingFailedException("unexpected key id");
            }
            return key.copy();
        };
    }

    static void requireParentDirectory(Path target, String field) throws WorkerException {
        Path parent = target.getParent();
        if (parent == null) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, field + " has no parent directory");
        }
        Optional<BasicFileAttributes> attrs;
        try {
            attrs = Fs.attributes(parent);
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, null, "checking the parent directory");
        }
        if (attrs.isEmpty()) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, field + " parent directory doesn't exist");
        }
        if (attrs.get().isOther() || attrs.get().isSymbolicLink()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, field + " parent directory is a link or reparse point");
        }
        if (!attrs.get().isDirectory()) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, field + " parent isn't a directory");
        }
    }

    static void requireVaultDirectory(Path vaultDir) throws WorkerException {
        Optional<BasicFileAttributes> attrs;
        try {
            attrs = Fs.attributes(vaultDir);
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, null, "checking the vault folder");
        }
        if (attrs.isEmpty()) {
            if (vaultDir.getParent() != null && !Errors.reachable(vaultDir.getParent())) {
                throw new WorkerException(ErrorCode.NETWORK_UNAVAILABLE, "vault storage is unavailable");
            }
            throw new WorkerException(ErrorCode.PAYLOAD_MISSING, "vault folder is missing");
        }
        if (attrs.get().isOther() || attrs.get().isSymbolicLink()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "vault folder is a link or reparse point");
        }
        if (!attrs.get().isDirectory()) {
            throw new WorkerException(ErrorCode.PAYLOAD_MISSING, "vault folder isn't a directory");
        }
    }

    private static byte[] readKeyFile(Path vaultDir) throws WorkerException {
        Path file = vaultDir.resolve(MasterkeyFiles.FILE_NAME);
        try {
            Optional<byte[]> bytes = Fs.readSmallFile(file, MasterkeyFiles.MAX_FILE_BYTES);
            if (bytes.isEmpty()) {
                throw new WorkerException(ErrorCode.PAYLOAD_MISSING, "key file is missing");
            }
            return bytes.get();
        } catch (Fs.TooLargeException e) {
            throw new WorkerException(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, "wrong password or damaged key file");
        } catch (Fs.NotRegularFileException e) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "key file isn't a regular file");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, vaultDir, "reading the key file");
        }
    }

    private static String readConfig(Path vaultDir) throws WorkerException {
        Path file = vaultDir.resolve(VAULT_CONFIG_FILE);
        byte[] bytes;
        try {
            Optional<byte[]> read = Fs.readSmallFile(file, MAX_CONFIG_BYTES);
            if (read.isEmpty()) {
                throw new WorkerException(ErrorCode.PAYLOAD_MISSING, "vault config is missing");
            }
            bytes = read.get();
        } catch (Fs.TooLargeException e) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "vault config is too large");
        } catch (Fs.NotRegularFileException e) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "vault config isn't a regular file");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, vaultDir, "reading the vault config");
        }
        for (byte b : bytes) {
            if (b < 0x20 || b > 0x7e) {
                throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "vault config isn't a compact token");
            }
        }
        return new String(bytes, StandardCharsets.US_ASCII);
    }

    private static Optional<byte[]> readOptional(Path file, String what) throws WorkerException {
        try {
            return Fs.readSmallFile(file, MasterkeyFiles.MAX_FILE_BYTES);
        } catch (Fs.TooLargeException e) {
            throw new WorkerException(ErrorCode.RECOVERY_REQUIRED, what + " is too large");
        } catch (Fs.NotRegularFileException e) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, what + " isn't a regular file");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, file.getParent(), "reading the " + what);
        }
    }

    private static byte[] readRequired(Path file, String what) throws WorkerException {
        Optional<byte[]> bytes = readOptional(file, what);
        if (bytes.isEmpty()) {
            throw new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, what + " vanished after it was written");
        }
        return bytes.get();
    }

    private static VaultConfig.UnverifiedVaultConfig decodeConfig(String token) throws WorkerException {
        VaultConfig.UnverifiedVaultConfig unverified;
        try {
            unverified = VaultConfig.decode(token);
        } catch (VaultConfigLoadException | RuntimeException e) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "vault config can't be decoded");
        }
        int allegedFormat;
        URI keyId;
        try {
            allegedFormat = unverified.allegedVaultVersion();
            keyId = unverified.getKeyId();
        } catch (RuntimeException e) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "vault config is incomplete");
        }
        if (allegedFormat != VAULT_FORMAT) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "unsupported vault format");
        }
        if (!KEY_ID.equals(keyId)) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "vault uses an unsupported key source");
        }
        return unverified;
    }

    private static VaultConfig verifyConfig(String token, Masterkey key) throws WorkerException {
        return verifyConfig(decodeConfig(token), key);
    }

    private static VaultConfig verifyConfig(VaultConfig.UnverifiedVaultConfig unverified, Masterkey key) throws WorkerException {
        byte[] raw = key.getEncoded();
        try {
            VaultConfig config = unverified.verify(raw, VAULT_FORMAT);
            CryptorProvider.Scheme scheme = config.getCipherCombo();
            if (scheme != CryptorProvider.Scheme.SIV_GCM && scheme != CryptorProvider.Scheme.SIV_CTRMAC) {
                throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "unsupported cipher combination");
            }
            return config;
        } catch (VaultKeyInvalidException e) {
            throw new WorkerException(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, "key doesn't match the vault config");
        } catch (VaultVersionMismatchException e) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "unsupported vault format");
        } catch (VaultConfigLoadException | RuntimeException e) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "vault config can't be verified");
        }
    }

    /** The verified config's {@code jti} as a canonical lowercase UUID, or UNSUPPORTED_FORMAT. */
    static String canonicalVaultId(String jti) throws WorkerException {
        if (jti == null || jti.length() != 36) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "vault ID isn't a UUID");
        }
        String lower = jti.toLowerCase(java.util.Locale.ROOT);
        if (!CANONICAL_UUID.matcher(lower).matches()) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "vault ID isn't a UUID");
        }
        // Round trip as a sanity check of the grammar.
        if (!UUID.fromString(lower).toString().equals(lower)) {
            throw new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "vault ID isn't a UUID");
        }
        return lower;
    }

    private static void deleteIfExists(Path file, Path vaultDir, String what) throws WorkerException {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, vaultDir, what);
        }
    }

    static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
