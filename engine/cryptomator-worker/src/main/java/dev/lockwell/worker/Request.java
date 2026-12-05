package dev.lockwell.worker;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * One parsed request. Password fields are held as {@code char[]} and must be wiped with
 * {@link #wipe()} (or taken with {@link #takeSecret(String)} and wiped by the taker).
 * {@link #toString()} never prints field values.
 */
final class Request {

    final long id;
    final String op;
    private final Map<String, String> strings;
    private final Map<String, Boolean> booleans;
    private final Map<String, Long> longs;
    private final Map<String, char[]> secrets;

    Request(long id, String op, Map<String, String> strings, Map<String, Boolean> booleans,
            Map<String, Long> longs, Map<String, char[]> secrets) {
        this.id = id;
        this.op = op;
        this.strings = Map.copyOf(strings);
        this.booleans = Map.copyOf(booleans);
        this.longs = Map.copyOf(longs);
        this.secrets = new HashMap<>(secrets);
    }

    String string(String name) throws WorkerException {
        String value = strings.get(name);
        if (value == null) {
            throw WorkerException.protocol("missing field " + name);
        }
        return value;
    }

    Optional<String> optionalString(String name) {
        return Optional.ofNullable(strings.get(name));
    }

    boolean bool(String name, boolean fallback) {
        Boolean value = booleans.get(name);
        return value == null ? fallback : value;
    }

    long number(String name) throws WorkerException {
        Long value = longs.get(name);
        if (value == null) {
            throw WorkerException.protocol("missing field " + name);
        }
        return value;
    }

    /**
     * Removes a password from this request and hands it over. The caller owns the array and
     * must wipe it.
     */
    synchronized char[] takeSecret(String name) throws WorkerException {
        char[] value = secrets.remove(name);
        if (value == null) {
            throw WorkerException.protocol("missing field " + name);
        }
        return value;
    }

    /** Wipes every password still held by this request. Safe to call more than once. */
    synchronized void wipe() {
        for (char[] value : secrets.values()) {
            Arrays.fill(value, '\0');
        }
        secrets.clear();
    }

    @Override
    public String toString() {
        return "Request[id=" + id + ", op=" + op + "]";
    }
}
