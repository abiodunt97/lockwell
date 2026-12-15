package dev.lockwell.worker;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** In-process tests of the request loop and progress throttling. */
class WorkerLoopTest {

    private static List<Map<String, Object>> lines(ByteArrayOutputStream out) {
        List<Map<String, Object>> result = new ArrayList<>();
        for (String line : out.toString(StandardCharsets.UTF_8).split("\n")) {
            if (!line.isEmpty()) {
                result.add(TestJson.object(line));
            }
        }
        return result;
    }

    private record Run(int code, List<Map<String, Object>> lines, int exitCalls) {
    }

    /** Serves the input, then holds EOF back until released, like a controller that keeps stdin open. */
    private static final class GatedInput extends InputStream {
        private final byte[] data;
        private int pos;
        private final CountDownLatch release = new CountDownLatch(1);

        GatedInput(byte[] data) {
            this.data = data;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (pos < data.length) {
                int n = Math.min(len, data.length - pos);
                System.arraycopy(data, pos, b, off, n);
                pos += n;
                return n;
            }
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return -1;
        }
    }

    /** Feeds {@code input}, waits for {@code expectedLines} output lines, then sends EOF. */
    private static Run run(String input, int expectedLines) throws Exception {
        SyncOutput out = new SyncOutput();
        AtomicInteger exits = new AtomicInteger();
        GatedInput in = new GatedInput(input.getBytes(StandardCharsets.UTF_8));
        Worker worker = new Worker(in, new Protocol(out), code -> exits.incrementAndGet(), new SecureRandom(), 10);
        AtomicInteger code = new AtomicInteger(-1);
        Thread t = new Thread(() -> code.set(worker.run()), "worker-loop-test");
        t.start();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (lines(out.snapshot()).size() < expectedLines && t.isAlive() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        in.release.countDown();
        t.join(TimeUnit.SECONDS.toMillis(30));
        assertFalse(t.isAlive(), "worker loop didn't end");
        return new Run(code.get(), lines(out.snapshot()), exits.get());
    }

    private static final class SyncOutput extends ByteArrayOutputStream {
        synchronized ByteArrayOutputStream snapshot() {
            ByteArrayOutputStream copy = new ByteArrayOutputStream();
            copy.writeBytes(toByteArray());
            return copy;
        }
    }

    @Test
    void helloThenEofExitsZero() throws Exception {
        Run r = run("{\"v\":1,\"id\":1,\"op\":\"hello\"}\n", 1);
        assertEquals(Protocol.EXIT_OK, r.code());
        assertEquals(1, r.lines().size());
        assertEquals(true, r.lines().getFirst().get("ok"));
        assertEquals(1L, r.lines().getFirst().get("id"));
    }

    @Test
    void eofDropsRequestsThatHaveNotStarted() throws Exception {
        // EOF means the controller is gone: queued work is skipped and running work is cancelled.
        Run r = run("{\"v\":1,\"id\":1,\"op\":\"hello\"}\n{\"v\":1,\"id\":2,\"op\":\"hello\"}\n", 0);
        assertEquals(Protocol.EXIT_OK, r.code());
        assertTrue(r.lines().size() <= 2);
    }

    @Test
    void unknownOpDoesNotStopTheLoop() throws Exception {
        Run r = run("{\"v\":1,\"id\":1,\"op\":\"nope\"}\n{\"v\":1,\"id\":2,\"op\":\"hello\"}\n", 2);
        assertEquals(Protocol.EXIT_OK, r.code());
        assertEquals(2, r.lines().size());
        assertEquals("PROTOCOL", ((Map<?, ?>) r.lines().get(0).get("error")).get("code"));
        assertEquals(true, r.lines().get(1).get("ok"));
    }

    @Test
    void malformedLineExitsTwo() throws Exception {
        Run r = run("{\"v\":1,\"id\":1,\"op\":\"hello\"}\nnot json\n{\"v\":1,\"id\":3,\"op\":\"hello\"}\n", 0);
        assertEquals(Protocol.EXIT_PROTOCOL, r.code());
        assertTrue(r.lines().stream().anyMatch(l -> Long.valueOf(0).equals(l.get("id"))
                && "PROTOCOL".equals(((Map<?, ?>) l.get("error")).get("code"))));
        assertTrue(r.lines().stream().noneMatch(l -> Long.valueOf(3).equals(l.get("id"))), "nothing after the bad line runs");
    }

    @Test
    void oversizeLineExitsTwo() throws Exception {
        Run r = run("x".repeat(Protocol.MAX_LINE_BYTES + 1) + "\n", 0);
        assertEquals(Protocol.EXIT_PROTOCOL, r.code());
        assertEquals(1, r.lines().size());
        assertEquals(0L, r.lines().getFirst().get("id"));
    }

    @Test
    void shutdownAnswersThenExits() throws Exception {
        Run r = run("{\"v\":1,\"id\":1,\"op\":\"shutdown\"}\n", 1);
        assertEquals(1, r.exitCalls());
        assertEquals(true, r.lines().getFirst().get("ok"));
    }

    @Test
    void cancelIsAnsweredForUnknownTargets() throws Exception {
        Run r = run("{\"v\":1,\"id\":1,\"op\":\"cancel\",\"target\":77}\n{\"v\":1,\"id\":2,\"op\":\"cancel\",\"target\":0}\n", 2);
        assertEquals(true, r.lines().get(0).get("ok"));
        assertEquals("PROTOCOL", ((Map<?, ?>) r.lines().get(1).get("error")).get("code"));
    }

    @Test
    void unknownHandleIsProtocol() throws Exception {
        Run r = run("{\"v\":1,\"id\":1,\"op\":\"close\",\"handle\":\"0123456789abcdef0123456789abcdef\"}\n", 1);
        assertEquals("PROTOCOL", ((Map<?, ?>) r.lines().getFirst().get("error")).get("code"));
    }

    @Test
    void progressIsThrottledTo250Ms() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        AtomicLong now = new AtomicLong(0);
        OpContext ctx = new OpContext(9, new AtomicBoolean(), new Protocol(out), now::get);
        ctx.progress(1, 10);
        now.addAndGet(100_000_000L);
        ctx.progress(2, 20);
        now.addAndGet(149_000_000L);
        ctx.progress(3, 30);
        now.addAndGet(1_000_000L);
        ctx.progress(4, 40);
        List<Map<String, Object>> events = lines(out);
        assertEquals(2, events.size());
        assertEquals(1L, events.get(0).get("filesDone"));
        assertEquals(4L, events.get(1).get("filesDone"));
        assertEquals(0L, events.get(1).get("filesTotal"));
        assertEquals(40L, events.get(1).get("bytesDone"));
        assertEquals(0L, events.get(1).get("bytesTotal"));
        assertEquals("progress", events.get(1).get("event"));
    }

    /** The client's stall timer counts every line as a sign of life, so a line that says nothing new isn't written. */
    @Test
    void progressThatSaysNothingNewIsntWritten() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        AtomicLong now = new AtomicLong(0);
        OpContext ctx = new OpContext(9, new AtomicBoolean(), new Protocol(out), now::get);
        ctx.progress(0, 0);
        for (int i = 0; i < 5; i++) {
            now.addAndGet(TimeUnit.MINUTES.toNanos(1));
            ctx.progress(0, 0);
        }
        assertEquals(1, lines(out).size());
        ctx.progress(0, 1);
        now.addAndGet(TimeUnit.MINUTES.toNanos(1));
        ctx.progress(0, 1);
        ctx.progress(1, 1);
        assertEquals(3, lines(out).size(), "either count is a change");
    }

    @Test
    void cancelFlagStopsAtTheNextSafePoint() {
        AtomicBoolean flag = new AtomicBoolean();
        OpContext ctx = new OpContext(1, flag, new Protocol(new ByteArrayOutputStream()));
        assertFalse(ctx.isCancelled());
        flag.set(true);
        WorkerException e = org.junit.jupiter.api.Assertions.assertThrows(WorkerException.class, ctx::checkCancelled);
        assertEquals(ErrorCode.CANCELLED, e.code());
        assertTrue(ctx.isCancelled());
    }
}
