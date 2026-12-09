package dev.lockwell.worker;

import com.fasterxml.jackson.core.JsonEncoding;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonGenerator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Map;

/**
 * Protocol constants and the stdout line writer (protocol sections 2 and 5).
 *
 * <p>Every write is one complete JSON line, written and flushed under a lock, so events and
 * responses from different threads never interleave. If stdout breaks, later writes are
 * dropped silently: the controller is gone and stdin EOF handling takes over.
 */
final class Protocol {

    static final int VERSION = 1;
    static final int MAX_LINE_BYTES = 1024 * 1024;

    static final int EXIT_OK = 0;
    static final int EXIT_PROTOCOL = 2;
    static final int EXIT_INTERNAL = 3;

    private static final JsonFactory JSON = JsonFactory.builder().build();

    private final OutputStream out;
    private boolean broken;

    Protocol(OutputStream out) {
        this.out = out;
    }

    /** A JSON body writer. Implementations write fields into an already open object. */
    @FunctionalInterface
    interface Fields {
        void write(JsonGenerator g) throws IOException;
    }

    void ok(long id, Map<String, ?> result) {
        writeLine(g -> {
            g.writeNumberField("v", VERSION);
            g.writeNumberField("id", id);
            g.writeBooleanField("ok", true);
            g.writeFieldName("result");
            writeValue(g, result);
        });
    }

    void error(long id, ErrorCode code, String message) {
        error(id, code, message, null);
    }

    /** An error that names the entry it's about with {@code path} (protocol section 2), unless that's null. */
    void error(long id, ErrorCode code, String message, String path) {
        writeLine(g -> {
            g.writeNumberField("v", VERSION);
            g.writeNumberField("id", id);
            g.writeBooleanField("ok", false);
            g.writeObjectFieldStart("error");
            g.writeStringField("code", code.name());
            g.writeStringField("message", message);
            if (path != null) {
                g.writeStringField("path", path);
            }
            g.writeEndObject();
        });
    }

    void event(long id, String event, Fields fields) {
        writeLine(g -> {
            g.writeNumberField("v", VERSION);
            g.writeNumberField("id", id);
            g.writeStringField("event", event);
            fields.write(g);
        });
    }

    synchronized boolean isBroken() {
        return broken;
    }

    private void writeLine(Fields fields) {
        byte[] line = render(fields);
        synchronized (this) {
            if (broken) {
                return;
            }
            try {
                out.write(line);
                out.write('\n');
                out.flush();
            } catch (IOException e) {
                broken = true;
            }
        }
    }

    static byte[] render(Fields fields) {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(256);
        try (JsonGenerator g = JSON.createGenerator(buffer, JsonEncoding.UTF8)) {
            g.writeStartObject();
            fields.write(g);
            g.writeEndObject();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return buffer.toByteArray();
    }

    /** Writes maps, lists, strings, numbers and booleans. Anything else is a bug. */
    static void writeValue(JsonGenerator g, Object value) throws IOException {
        switch (value) {
            case null -> g.writeNull();
            case String s -> g.writeString(s);
            case Boolean b -> g.writeBoolean(b);
            case Integer i -> g.writeNumber(i);
            case Long l -> g.writeNumber(l);
            case Map<?, ?> map -> {
                g.writeStartObject();
                for (Map.Entry<?, ?> entry : map.entrySet()) {
                    g.writeFieldName((String) entry.getKey());
                    writeValue(g, entry.getValue());
                }
                g.writeEndObject();
            }
            case List<?> list -> {
                g.writeStartArray();
                for (Object item : list) {
                    writeValue(g, item);
                }
                g.writeEndArray();
            }
            default -> throw new IllegalArgumentException("unsupported result value type");
        }
    }
}
