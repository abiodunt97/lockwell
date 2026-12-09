package dev.lockwell.worker;

import java.util.Objects;

/**
 * A failure that maps to one protocol error code. The message goes on the wire, so it must be
 * short and must never contain a password, key material, a decrypted name or a stack trace.
 * Causes are deliberately not kept, so nothing from an upstream exception can leak into the
 * message or a log line by accident.
 *
 * <p>A failure about one entry of a tree walk can name it apart from the message
 * ({@link #path()}, the {@code path} of the error on the wire, protocol section 2). That path may
 * hold decrypted names, so it's never logged and never part of the message.
 */
public final class WorkerException extends Exception {

    private final ErrorCode code;
    private final String path;

    public WorkerException(ErrorCode code, String message) {
        this(code, message, null);
    }

    private WorkerException(ErrorCode code, String message, String path) {
        super(Objects.requireNonNull(message), null, false, false);
        this.code = Objects.requireNonNull(code);
        this.path = path;
    }

    public ErrorCode code() {
        return code;
    }

    /** The relative path of the entry this failure is about (protocol section 3), or null. */
    String path() {
        return path;
    }

    /** This failure, about the entry at {@code path}, a relative path in the grammar of protocol section 3. */
    WorkerException at(String path) {
        return new WorkerException(code, getMessage(), Objects.requireNonNull(path));
    }

    public static WorkerException protocol(String message) {
        return new WorkerException(ErrorCode.PROTOCOL, message);
    }

    public static WorkerException cancelled() {
        return new WorkerException(ErrorCode.CANCELLED, "cancelled");
    }

    @Override
    public String toString() {
        return code + ": " + getMessage();
    }
}
