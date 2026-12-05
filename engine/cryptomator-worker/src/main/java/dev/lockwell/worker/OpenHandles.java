package dev.lockwell.worker;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Counts the file channels, streams and directory streams that are open on one mount
 * (protocol section 4.11), and when one last opened or closed, which is what
 * {@code mountActivity} reports (protocol section 4.17). Thread safe: the mount provider calls
 * in from many threads, and {@code unmount} waits on the executor thread.
 *
 * <p>Each open handle holds one {@link Ticket}. A ticket gives its count back exactly once,
 * however often it's released.
 */
final class OpenHandles {

    private final AtomicInteger count = new AtomicInteger();
    private final AtomicLong lastChange = new AtomicLong(System.nanoTime());
    private final Object monitor = new Object();

    /** One counted handle. */
    static final class Ticket {
        private final OpenHandles owner;
        private final AtomicBoolean released = new AtomicBoolean();

        private Ticket(OpenHandles owner) {
            this.owner = owner;
        }

        /** Gives the count back. Only the first call does anything. */
        void release() {
            if (released.compareAndSet(false, true)) {
                owner.closed();
            }
        }
    }

    /**
     * Counts a handle that is about to be opened. The caller releases the ticket when the open
     * fails or when the handle closes, so an open that's still running counts too.
     */
    Ticket open() {
        count.incrementAndGet();
        lastChange.set(System.nanoTime());
        return new Ticket(this);
    }

    private void closed() {
        lastChange.set(System.nanoTime());
        if (count.decrementAndGet() == 0) {
            synchronized (monitor) {
                monitor.notifyAll();
            }
        }
    }

    /** Handles open right now. The value may change at any moment. */
    int count() {
        return count.get();
    }

    /**
     * Milliseconds since a handle was last opened or closed, or since this counter was made if
     * none ever was. 0 while anything is open: a program reading or writing through an open
     * handle is activity too.
     */
    long idleMillis() {
        if (count.get() > 0) {
            return 0;
        }
        return Math.max(0, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - lastChange.get()));
    }

    /**
     * Waits up to {@code timeoutMillis} for the count to reach 0. Returns true at once when
     * nothing is open, false if something is still open when the time is up.
     */
    boolean awaitNone(long timeoutMillis) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0, timeoutMillis));
        synchronized (monitor) {
            while (count.get() > 0) {
                long left = deadline - System.nanoTime();
                if (left <= 0) {
                    return false;
                }
                TimeUnit.NANOSECONDS.timedWait(monitor, left);
            }
        }
        return true;
    }
}
