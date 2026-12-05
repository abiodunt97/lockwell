package dev.lockwell.worker;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;

/**
 * Splits a byte stream into {@code \n} terminated lines with a hard length limit. It never
 * calls {@code readLine} on unbounded input. Consumed input bytes are zeroed in the read
 * buffer, and {@link #wipeLine()} zeroes the current line, because request lines carry
 * passwords.
 *
 * <p>Not thread safe. One reader thread owns an instance.
 */
final class LineReader {

    enum Status {
        /** A complete line is in {@link #buffer()} with length {@link #length()}. */
        LINE,
        /** End of input at a line boundary. */
        EOF,
        /** End of input after a partial line. The partial bytes were wiped. */
        TRUNCATED_EOF,
        /** The line is longer than the limit. Its bytes were wiped and the stream is unusable. */
        OVERSIZE
    }

    private final InputStream in;
    private final int maxLineBytes;
    private final byte[] chunk;
    private final byte[] line;
    private int chunkPos;
    private int chunkLimit;
    private int lineLength;

    LineReader(InputStream in, int maxLineBytes, int chunkBytes) {
        if (maxLineBytes <= 0 || chunkBytes <= 0) {
            throw new IllegalArgumentException("limits must be positive");
        }
        this.in = in;
        this.maxLineBytes = maxLineBytes;
        this.chunk = new byte[chunkBytes];
        this.line = new byte[maxLineBytes];
    }

    /** Reads the next line. The previous line is wiped first. */
    Status next() throws IOException {
        wipeLine();
        while (true) {
            if (chunkPos == chunkLimit) {
                Arrays.fill(chunk, 0, chunkLimit, (byte) 0);
                chunkPos = 0;
                chunkLimit = 0;
                int n = in.read(chunk, 0, chunk.length);
                if (n < 0) {
                    if (lineLength == 0) {
                        return Status.EOF;
                    }
                    wipeLine();
                    return Status.TRUNCATED_EOF;
                }
                chunkLimit = n;
                continue;
            }
            int end = chunkPos;
            while (end < chunkLimit && chunk[end] != '\n') {
                end++;
            }
            int take = end - chunkPos;
            if (take > maxLineBytes - lineLength) {
                Arrays.fill(chunk, 0, chunkLimit, (byte) 0);
                chunkPos = chunkLimit;
                wipeLine();
                return Status.OVERSIZE;
            }
            System.arraycopy(chunk, chunkPos, line, lineLength, take);
            lineLength += take;
            Arrays.fill(chunk, chunkPos, end, (byte) 0);
            if (end < chunkLimit) {
                chunk[end] = 0;
                chunkPos = end + 1;
                return Status.LINE;
            }
            chunkPos = chunkLimit;
        }
    }

    /** The internal line buffer. Valid bytes are {@code [0, length())}. Don't keep a reference. */
    byte[] buffer() {
        return line;
    }

    int length() {
        return lineLength;
    }

    /** Zeroes the current line. */
    void wipeLine() {
        Arrays.fill(line, 0, lineLength, (byte) 0);
        lineLength = 0;
    }

    /** Zeroes every buffer. Call before dropping the reader. */
    void wipeAll() {
        wipeLine();
        Arrays.fill(chunk, (byte) 0);
        chunkPos = 0;
        chunkLimit = 0;
    }
}
