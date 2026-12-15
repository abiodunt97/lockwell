package dev.lockwell.worker;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;

/**
 * State for one running request: its id, its cancellation flag and throttled progress events.
 * Progress events are written at most every 250 ms, and only when a count changed (protocol
 * section 4.4).
 */
final class OpContext {

    static final long PROGRESS_INTERVAL_NANOS = TimeUnit.MILLISECONDS.toNanos(250);

    final long id;
    private final AtomicBoolean cancelled;
    private final Protocol out;
    private final LongSupplier clock;
    private long lastProgress;
    private long lastFiles;
    private long lastBytes;
    private boolean progressSent;
    /** True once the request was answered while a file job was still stuck in storage. */
    private boolean stuck;

    OpContext(long id, AtomicBoolean cancelled, Protocol out) {
        this(id, cancelled, out, System::nanoTime);
    }

    OpContext(long id, AtomicBoolean cancelled, Protocol out, LongSupplier clock) {
        this.id = id;
        this.cancelled = cancelled;
        this.out = out;
        this.clock = clock;
    }

    /** Throws {@link ErrorCode#CANCELLED} if the request was cancelled. Call at safe points only. */
    void checkCancelled() throws WorkerException {
        if (cancelled.get()) {
            throw WorkerException.cancelled();
        }
    }

    boolean isCancelled() {
        return cancelled.get();
    }

    /** Says that a file job never came back from storage, so the request ends without it. */
    void leftAStuckJob() {
        stuck = true;
    }

    boolean hasStuckJob() {
        return stuck;
    }

    void event(String name, Protocol.Fields fields) {
        out.event(id, name, fields);
    }

    /**
     * Writes a progress event unless one was written less than 250 ms ago or nothing changed since
     * the last one. The client takes a worker that writes nothing for 5 minutes for stalled
     * storage, so a line that only repeats the last one would hide a stall for good.
     */
    void progress(long filesDone, long bytesDone) {
        long now = clock.getAsLong();
        if (progressSent && (now - lastProgress < PROGRESS_INTERVAL_NANOS || (filesDone == lastFiles && bytesDone == lastBytes))) {
            return;
        }
        progressSent = true;
        lastProgress = now;
        lastFiles = filesDone;
        lastBytes = bytesDone;
        out.event(id, "progress", g -> {
            g.writeNumberField("filesDone", filesDone);
            g.writeNumberField("filesTotal", 0);
            g.writeNumberField("bytesDone", bytesDone);
            g.writeNumberField("bytesTotal", 0);
        });
    }
}
