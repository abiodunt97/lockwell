package dev.lockwell.worker;

import java.util.Objects;

/**
 * A failure that maps to one protocol error code. The message goes on the wire, so it must be
 * short and must never contain a password, key material, a decrypted name or a stack trace.
 * Causes are deliberately not kept, so nothing from an upstream exception can leak into the
 * message or a log line by accident.
 */
public final class WorkerException extends Exception {

    private final ErrorCode code;

    public WorkerException(ErrorCode code, String message) {
        super(Objects.requireNonNull(message), null, false, false);
        this.code = Objects.requireNonNull(code);
    }

    public ErrorCode code() {
        return code;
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
