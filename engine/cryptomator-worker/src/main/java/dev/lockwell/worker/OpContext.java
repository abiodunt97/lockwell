package dev.lockwell.worker;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;

/**
 * State for one running request: its id, its cancellation flag and throttled progress events.
 * Progress events are written at most every 250 ms (protocol section 4.4).
 */
final class OpContext {

    static final long PROGRESS_INTERVAL_NANOS = TimeUnit.MILLISECONDS.toNanos(250);

    final long id;
    private final AtomicBoolean cancelled;
    private final Protocol out;
    private final LongSupplier clock;
    private long lastProgress;
    private boolean progressSent;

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

    void event(String name, Protocol.Fields fields) {
        out.event(id, name, fields);
    }

    /** Writes a progress event unless one was written less than 250 ms ago. */
    void progress(long filesDone, long bytesDone) {
        long now = clock.getAsLong();
        if (progressSent && now - lastProgress < PROGRESS_INTERVAL_NANOS) {
            return;
        }
        progressSent = true;
        lastProgress = now;
        out.event(id, "progress", g -> {
            g.writeNumberField("filesDone", filesDone);
            g.writeNumberField("filesTotal", 0);
            g.writeNumberField("bytesDone", bytesDone);
            g.writeNumberField("bytesTotal", 0);
        });
    }
}
