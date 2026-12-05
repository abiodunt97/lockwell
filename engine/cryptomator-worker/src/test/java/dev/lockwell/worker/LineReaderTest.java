package dev.lockwell.worker;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LineReaderTest {

    private static LineReader reader(String text, int max, int chunk) {
        return new LineReader(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), max, chunk);
    }

    private static String current(LineReader r) {
        return new String(r.buffer(), 0, r.length(), StandardCharsets.UTF_8);
    }

    @Test
    void splitsLinesAcrossSmallChunks() throws IOException {
        LineReader r = reader("first\nsecond line\n\nlast\n", 64, 3);
        assertEquals(LineReader.Status.LINE, r.next());
        assertEquals("first", current(r));
        assertEquals(LineReader.Status.LINE, r.next());
        assertEquals("second line", current(r));
        assertEquals(LineReader.Status.LINE, r.next());
        assertEquals("", current(r));
        assertEquals(LineReader.Status.LINE, r.next());
        assertEquals("last", current(r));
        assertEquals(LineReader.Status.EOF, r.next());
    }

    @Test
    void lineAtExactLimitIsAccepted() throws IOException {
        String line = "x".repeat(16);
        LineReader r = reader(line + "\n", 16, 5);
        assertEquals(LineReader.Status.LINE, r.next());
        assertEquals(line, current(r));
    }

    @Test
    void lineOverLimitIsOversizeAndWiped() throws IOException {
        LineReader r = reader("x".repeat(17) + "\n", 16, 5);
        assertEquals(LineReader.Status.OVERSIZE, r.next());
        assertEquals(0, r.length());
        byte[] zeros = new byte[16];
        assertArrayEquals(zeros, r.buffer());
    }

    @Test
    void partialLineAtEofIsTruncatedAndWiped() throws IOException {
        LineReader r = reader("complete\nsecret-partial", 64, 4);
        assertEquals(LineReader.Status.LINE, r.next());
        assertEquals(LineReader.Status.TRUNCATED_EOF, r.next());
        assertEquals(0, r.length());
        assertTrue(allZero(r.buffer()));
    }

    @Test
    void wipeLineZeroesTheBuffer() throws IOException {
        LineReader r = reader("{\"password\":\"hunter2\"}\n", 64, 8);
        assertEquals(LineReader.Status.LINE, r.next());
        r.wipeLine();
        assertEquals(0, r.length());
        assertTrue(allZero(r.buffer()));
    }

    @Test
    void consumedChunkBytesAreZeroed() throws IOException {
        byte[] data = "abc\ndef\n".getBytes(StandardCharsets.UTF_8);
        InputStream in = new ByteArrayInputStream(data);
        LineReader r = new LineReader(in, 64, 64);
        assertEquals(LineReader.Status.LINE, r.next());
        assertEquals(LineReader.Status.LINE, r.next());
        assertEquals(LineReader.Status.EOF, r.next());
        r.wipeAll();
        assertTrue(allZero(r.buffer()));
    }

    private static boolean allZero(byte[] bytes) {
        byte[] zeros = new byte[bytes.length];
        return Arrays.equals(zeros, bytes);
    }
}
