package dev.lockwell.worker;

import org.cryptomator.cryptofs.ContentRootMissingException;
import org.cryptomator.cryptofs.FileNameTooLongException;
import org.cryptomator.cryptofs.FileSystemNeedsMigrationException;
import org.cryptomator.cryptofs.InvalidFileNodeException;
import org.cryptomator.cryptofs.VaultConfigLoadException;
import org.cryptomator.cryptofs.VaultKeyInvalidException;
import org.cryptomator.cryptofs.VaultVersionMismatchException;
import org.cryptomator.cryptofs.common.FileSystemCapabilityChecker;
import org.cryptomator.cryptolib.api.AuthenticationFailedException;
import org.cryptomator.cryptolib.api.MasterkeyLoadingFailedException;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.FileSystemAlreadyExistsException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Locale;

/**
 * Maps exceptions to protocol error codes. Messages are fixed strings chosen here. Nothing
 * from an exception message is copied, because upstream messages can contain paths inside the
 * vault, tokens or other detail that must not reach the controller.
 */
final class Errors {

    /** Below this many usable bytes a failed write is reported as a full disk. */
    private static final long LOW_SPACE_BYTES = 8L * 1024 * 1024;

    private Errors() {
    }

    /** What a step was doing, used to pick codes for errors that depend on context. */
    enum Step {
        /** Reading vault metadata or ciphertext. Missing files mean the payload is missing. */
        READ_VAULT,
        /** Reading a source tree the controller handed us. Vanishing files mean it changed. */
        READ_SOURCE,
        /** Writing new files that we create (vault content, export target, staged key file). */
        WRITE,
        /** Replacing or moving a live file. Network failures leave the outcome unknown. */
        REPLACE
    }

    /**
     * Maps an I/O failure. {@code probe} is a path on the affected storage (for example the
     * vault directory). If it can no longer be reached after the failure, the storage is
     * treated as unavailable. May be null.
     */
    static WorkerException io(IOException e, Step step, Path probe, String what) {
        // A file header that is cut short is an IllegalArgumentException inside cryptofs's IOException.
        if (hasCause(e, AuthenticationFailedException.class)
                || (step == Step.READ_VAULT && hasCause(e, IllegalArgumentException.class))) {
            return new WorkerException(ErrorCode.VERIFICATION_FAILED, what + ": encrypted data failed its integrity check");
        }
        if (e instanceof InvalidFileNodeException) {
            return new WorkerException(ErrorCode.VERIFICATION_FAILED, what + ": the record that says what an item is is missing");
        }
        if (e instanceof ContentRootMissingException) {
            return new WorkerException(ErrorCode.PAYLOAD_MISSING, "vault content root is missing");
        }
        if (e instanceof VaultKeyInvalidException) {
            return new WorkerException(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, "wrong password or damaged key file");
        }
        if (e instanceof VaultVersionMismatchException || e instanceof VaultConfigLoadException
                || e instanceof FileSystemNeedsMigrationException) {
            return new WorkerException(ErrorCode.UNSUPPORTED_FORMAT, "unsupported vault format");
        }
        if (e instanceof FileSystemCapabilityChecker.MissingCapabilityException) {
            return new WorkerException(ErrorCode.UNSUPPORTED_FS, "storage lacks a required capability");
        }
        if (e instanceof FileNameTooLongException) {
            return new WorkerException(ErrorCode.PATH_UNSAFE, what + ": a name is too long for the vault");
        }
        if (e instanceof AtomicMoveNotSupportedException) {
            return new WorkerException(ErrorCode.UNSUPPORTED_FS, what + ": atomic move isn't supported");
        }
        if (e instanceof AccessDeniedException) {
            return new WorkerException(ErrorCode.PERMISSION_DENIED, what + ": access denied");
        }
        if (e instanceof FileAlreadyExistsException || e instanceof DirectoryNotEmptyException) {
            return new WorkerException(ErrorCode.DESTINATION_EXISTS, what + ": destination exists");
        }
        if (e instanceof NoSuchFileException || e instanceof NotDirectoryException) {
            if (!reachable(probe)) {
                return unavailable(step, what);
            }
            return switch (step) {
                case READ_SOURCE -> new WorkerException(ErrorCode.SOURCE_CHANGED, what + ": an item disappeared during the operation");
                case READ_VAULT -> new WorkerException(ErrorCode.PAYLOAD_MISSING, what + ": vault data is missing");
                case WRITE, REPLACE -> new WorkerException(ErrorCode.PAYLOAD_MISSING, what + ": a required directory is missing");
            };
        }
        if (looksLikeLowSpace(e, probe, step)) {
            return new WorkerException(ErrorCode.INSUFFICIENT_SPACE, what + ": not enough free space");
        }
        if (looksBusy(e)) {
            return new WorkerException(ErrorCode.ITEM_BUSY, what + ": file is in use");
        }
        if (!reachable(probe) || looksLikeNetwork(e)) {
            return unavailable(step, what);
        }
        if (step == Step.REPLACE) {
            return new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, what + ": I/O error");
        }
        return new WorkerException(fallbackFor(step), what + ": I/O error");
    }

    /** Code for an I/O error that matched nothing more specific, on storage that is still reachable. */
    private static ErrorCode fallbackFor(Step step) {
        return switch (step) {
            case READ_SOURCE, READ_VAULT -> ErrorCode.NETWORK_UNAVAILABLE;
            case WRITE, REPLACE -> ErrorCode.WRITE_OUTCOME_UNKNOWN;
        };
    }

    private static WorkerException unavailable(Step step, String what) {
        if (step == Step.REPLACE) {
            return new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, what + ": storage became unavailable");
        }
        return new WorkerException(ErrorCode.NETWORK_UNAVAILABLE, what + ": storage is unavailable");
    }

    /** Maps anything thrown by an operation that wasn't already a {@link WorkerException}. */
    static WorkerException unexpected(Throwable t, Path probe, String what) {
        return switch (t) {
            case WorkerException w -> w;
            case UncheckedIOException u -> io(u.getCause(), Step.READ_VAULT, probe, what);
            case IOException io -> io(io, Step.READ_VAULT, probe, what);
            case MasterkeyLoadingFailedException m ->
                    new WorkerException(ErrorCode.AUTH_FAILED_OR_KEY_METADATA_INVALID, "wrong password or damaged key file");
            case AuthenticationFailedException a ->
                    new WorkerException(ErrorCode.VERIFICATION_FAILED, what + ": encrypted data failed its integrity check");
            case FileSystemAlreadyExistsException f ->
                    new WorkerException(ErrorCode.ITEM_BUSY, "vault is already open in this worker");
            case InvalidPathException i -> new WorkerException(ErrorCode.PATH_UNSAFE, what + ": invalid path");
            default -> new WorkerException(ErrorCode.INTERNAL, what + ": unexpected error");
        };
    }

    static boolean hasCause(Throwable t, Class<? extends Throwable> type) {
        int depth = 0;
        for (Throwable c = t; c != null && depth < 16; c = c.getCause(), depth++) {
            if (type.isInstance(c)) {
                return true;
            }
        }
        return false;
    }

    /** True when {@code probe} is null or its attributes can still be read. */
    static boolean reachable(Path probe) {
        if (probe == null) {
            return true;
        }
        try {
            Files.readAttributes(probe, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    private static boolean looksLikeLowSpace(IOException e, Path probe, Step step) {
        if (step != Step.WRITE && step != Step.REPLACE) {
            return false;
        }
        String text = messageChain(e);
        if (text.contains("no space left") || text.contains("not enough space") || text.contains("disk full")
                || text.contains("quota")) {
            return true;
        }
        if (probe == null) {
            return false;
        }
        try {
            FileStore store = Files.getFileStore(probe);
            return store.getUsableSpace() < LOW_SPACE_BYTES;
        } catch (IOException | RuntimeException ignored) {
            return false;
        }
    }

    private static boolean looksBusy(IOException e) {
        if (!(e instanceof FileSystemException)) {
            return false;
        }
        String text = messageChain(e);
        return text.contains("being used by another process") || text.contains("resource busy")
                || text.contains("sharing violation") || text.contains("locked a portion");
    }

    private static boolean looksLikeNetwork(IOException e) {
        String text = messageChain(e);
        return text.contains("network") || text.contains("host is down") || text.contains("stale file handle")
                || text.contains("connection") || text.contains("timed out") || text.contains("semaphore timeout");
    }

    /** Lowercase concatenation of the exception chain's messages, used only for classification. */
    private static String messageChain(Throwable t) {
        StringBuilder sb = new StringBuilder();
        int depth = 0;
        for (Throwable c = t; c != null && depth < 8; c = c.getCause(), depth++) {
            String message = c instanceof FileSystemException fse ? fse.getReason() : c.getMessage();
            if (message != null) {
                sb.append(message.toLowerCase(Locale.ROOT)).append('\n');
            }
        }
        return sb.toString();
    }
}
