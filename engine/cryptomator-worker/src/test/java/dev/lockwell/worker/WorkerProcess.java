package dev.lockwell.worker;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Starts the shaded worker jar as a child process with the controller's hardening flags and
 * talks the line protocol over its pipes. Test code only.
 */
final class WorkerProcess implements AutoCloseable {

    private static final String EOF = "\u0000EOF";

    final Process process;
    private final OutputStream stdin;
    private final BlockingQueue<String> lines = new LinkedBlockingQueue<>();
    private final StringBuffer stdoutCopy = new StringBuffer();
    private final StringBuffer stderr = new StringBuffer();
    private long nextId = 1;

    /** {@code path} is the entry an error names (protocol section 2), or null. */
    record Response(long id, boolean ok, Map<String, Object> result, String code, String message, String path,
                    List<Map<String, Object>> events) {

        List<Map<String, Object>> events(String name) {
            return events.stream().filter(e -> name.equals(e.get("event"))).toList();
        }
    }

    static Path jar() {
        String property = System.getProperty("lockwell.worker.jar");
        if (property == null) {
            throw new IllegalStateException("lockwell.worker.jar isn't set. Run the end-to-end tests with mvn verify.");
        }
        Path jar = Path.of(property);
        if (!Files.isRegularFile(jar)) {
            throw new IllegalStateException("worker jar not found: " + jar);
        }
        return jar;
    }

    static List<String> command(Path errorDir) {
        Path java = Path.of(System.getProperty("java.home"), "bin", "java");
        return List.of(java.toString(),
                "-XX:+DisableAttachMechanism",
                "-XX:-CreateCoredumpOnCrash",
                "-XX:+DisplayVMOutputToStderr",
                "-Xlog:disable",
                "-Xlog:all=warning:stderr",
                "-XX:ErrorFile=" + errorDir.resolve("hs_err_%p.log"),
                "-XX:ReplayDataFile=" + errorDir.resolve("replay_pid%p.log"),
                "-Xmx512m",
                "-Xss2m",
                "-XX:+UseSerialGC",
                "--enable-native-access=ALL-UNNAMED",
                "-Dfile.encoding=UTF-8",
                "-Dstdout.encoding=UTF-8",
                "-jar", jar().toString());
    }

    WorkerProcess(Path errorDir) throws IOException {
        this(errorDir, List.of());
    }

    /** A worker started through {@code prefix}, such as a shell that sets a limit first, then {@code exec "$0" "$@"}. */
    WorkerProcess(Path errorDir, List<String> prefix) throws IOException {
        List<String> full = new java.util.ArrayList<>(prefix);
        full.addAll(command(errorDir));
        ProcessBuilder pb = new ProcessBuilder(full);
        pb.redirectInput(ProcessBuilder.Redirect.PIPE);
        useUtf8Locale(pb.environment());
        process = pb.start();
        stdin = process.getOutputStream();
        Thread out = new Thread(() -> pump(process.getInputStream(), true), "worker-stdout");
        out.setDaemon(true);
        out.start();
        Thread err = new Thread(() -> pump(process.getErrorStream(), false), "worker-stderr");
        err.setDaemon(true);
        err.start();
    }

    /**
     * Starts the worker the way the Rust launcher does (crates/engine-api/src/worker.rs): on
     * Linux without a UTF-8 locale (a container, a service, a minimal session), Java would read
     * and write file names as ASCII, so the worker gets {@code LC_ALL=C.UTF-8}. macOS always
     * uses UTF-8 file names, and Windows uses its own.
     */
    static void useUtf8Locale(java.util.Map<String, String> env) {
        if (!System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("linux")) {
            return;
        }
        for (String name : List.of("LC_ALL", "LC_CTYPE", "LANG")) {
            String value = env.get(name);
            if (value != null && !value.isEmpty()) {
                String lower = value.toLowerCase(java.util.Locale.ROOT);
                if (lower.contains("utf-8") || lower.contains("utf8")) {
                    return;
                }
                break;
            }
        }
        env.put("LC_ALL", "C.UTF-8");
    }

    private void pump(InputStream stream, boolean protocol) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (protocol) {
                    stdoutCopy.append(line).append('\n');
                    lines.add(line);
                } else {
                    stderr.append(line).append('\n');
                }
            }
        } catch (IOException ignored) {
            // Process ended.
        } finally {
            if (protocol) {
                lines.add(EOF);
            }
        }
    }

    long nextId() {
        return nextId++;
    }

    /** Sends a request and waits for its final response, collecting events on the way. */
    Response call(String op, Map<String, ?> fields) throws Exception {
        long id = nextId();
        send(id, op, fields);
        return awaitResponse(id, 300);
    }

    Response call(String op) throws Exception {
        return call(op, Map.of());
    }

    void send(long id, String op, Map<String, ?> fields) throws IOException {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("v", 1);
        request.put("id", id);
        request.put("op", op);
        request.putAll(fields);
        sendRaw(TestJson.write(request));
    }

    synchronized void sendRaw(String line) throws IOException {
        sendBytes((line + "\n").getBytes(StandardCharsets.UTF_8));
    }

    synchronized void sendBytes(byte[] bytes) throws IOException {
        stdin.write(bytes);
        stdin.flush();
    }

    void closeStdin() throws IOException {
        stdin.close();
    }

    /** Next protocol line as a map, or null at EOF. */
    Map<String, Object> nextLine(long timeoutSeconds) throws InterruptedException {
        String line = lines.poll(timeoutSeconds, TimeUnit.SECONDS);
        if (line == null) {
            throw new AssertionError("no line from worker within " + timeoutSeconds + " s. stderr:\n" + stderr);
        }
        if (line.equals(EOF)) {
            lines.add(EOF);
            return null;
        }
        return TestJson.object(line);
    }

    @SuppressWarnings("unchecked")
    Response awaitResponse(long id, long timeoutSeconds) throws InterruptedException {
        List<Map<String, Object>> events = new ArrayList<>();
        while (true) {
            Map<String, Object> line = nextLine(timeoutSeconds);
            if (line == null) {
                throw new AssertionError("worker closed stdout before answering " + id + ". stderr:\n" + stderr);
            }
            if (((Number) line.get("v")).intValue() != 1) {
                throw new AssertionError("bad v in " + line);
            }
            long lineId = ((Number) line.get("id")).longValue();
            if (lineId != id) {
                throw new AssertionError("unexpected line for id " + lineId + " while waiting for " + id + ": " + line);
            }
            if (line.containsKey("event")) {
                events.add(line);
                continue;
            }
            boolean ok = (Boolean) line.get("ok");
            if (ok) {
                return new Response(id, true, (Map<String, Object>) line.get("result"), null, null, null, events);
            }
            Map<String, Object> error = (Map<String, Object>) line.get("error");
            return new Response(id, false, null, (String) error.get("code"), (String) error.get("message"),
                    (String) error.get("path"), events);
        }
    }

    int waitForExit(long timeoutSeconds) throws InterruptedException {
        if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
            throw new AssertionError("worker didn't exit within " + timeoutSeconds + " s");
        }
        return process.exitValue();
    }

    String stdoutCopy() {
        return stdoutCopy.toString();
    }

    String stderr() {
        return stderr.toString();
    }

    @Override
    public void close() {
        try {
            stdin.close();
        } catch (IOException ignored) {
            // Already closed.
        }
        try {
            if (!process.waitFor(20, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
        } catch (InterruptedException e) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
        }
    }
}
