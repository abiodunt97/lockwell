package dev.lockwell.worker;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.IntConsumer;
import java.util.regex.Pattern;

/**
 * The request loop (protocol sections 1, 2 and 4).
 *
 * <p>The calling thread reads stdin and parses lines. {@code cancel} is answered on that
 * thread right away. Every other request goes to one executor thread, so requests run one at a
 * time and in order, while a cancel can still reach a running request through its
 * {@link AtomicBoolean} flag. Sessions are touched only by the executor thread.
 */
final class Worker {

    private static final Logger LOG = LoggerFactory.getLogger(Worker.class);

    static final long UNMOUNT_RETRY_MILLIS = 10_000;
    private static final int READ_CHUNK_BYTES = 64 * 1024;
    private static final Pattern HANDLE = Pattern.compile("[0-9a-f]{32}");
    private static final HexFormat HEX = HexFormat.of();

    private final InputStream in;
    private final Protocol out;
    private final IntConsumer exit;
    private final RequestParser parser = new RequestParser();
    private final ExecutorService executor;
    private final Map<Long, AtomicBoolean> cancelFlags = new ConcurrentHashMap<>();
    private final Set<Long> seenIds = new HashSet<>();
    private final AtomicBoolean closing = new AtomicBoolean();
    private final SecureRandom random;
    private final MasterkeyFiles keys;
    private final VaultOps vaults;
    private final long unmountRetryMillis;

    // Executor thread only.
    private final Map<String, Session> sessions = new HashMap<>();
    private List<MountProviders.Selected> providers;

    Worker(InputStream in, Protocol out, IntConsumer exit, SecureRandom random, long unmountRetryMillis) {
        this.in = in;
        this.out = out;
        this.exit = exit;
        this.random = random;
        this.keys = new MasterkeyFiles(random);
        this.vaults = new VaultOps(keys);
        this.unmountRetryMillis = unmountRetryMillis;
        this.executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "lockwell-worker-op");
            t.setDaemon(true);
            return t;
        });
    }

    /** Runs until stdin ends, a fatal protocol error happens or {@code shutdown} exits. Returns the exit status. */
    int run() {
        LineReader reader = new LineReader(in, Protocol.MAX_LINE_BYTES, READ_CHUNK_BYTES);
        try {
            while (true) {
                LineReader.Status status;
                try {
                    status = reader.next();
                } catch (IOException e) {
                    return finish(Protocol.EXIT_OK);
                }
                switch (status) {
                    case LINE -> {
                        if (!handleLine(reader)) {
                            return finish(Protocol.EXIT_PROTOCOL);
                        }
                    }
                    case EOF, TRUNCATED_EOF -> {
                        return finish(Protocol.EXIT_OK);
                    }
                    case OVERSIZE -> {
                        out.error(0, ErrorCode.PROTOCOL, "request line is longer than 1 MiB");
                        return finish(Protocol.EXIT_PROTOCOL);
                    }
                }
            }
        } finally {
            reader.wipeAll();
        }
    }

    /** Returns false if the stream can't be trusted any more. */
    private boolean handleLine(LineReader reader) {
        Request request;
        try {
            request = parser.parse(reader.buffer(), reader.length());
        } catch (RequestParser.FatalProtocolException e) {
            out.error(0, ErrorCode.PROTOCOL, e.getMessage());
            return false;
        } catch (RequestParser.RejectedRequestException e) {
            if (!seenIds.add(e.id)) {
                out.error(0, ErrorCode.PROTOCOL, "duplicate request id");
                return false;
            }
            out.error(e.id, ErrorCode.PROTOCOL, e.error.getMessage());
            return true;
        } finally {
            reader.wipeLine();
        }
        if (!seenIds.add(request.id)) {
            request.wipe();
            out.error(0, ErrorCode.PROTOCOL, "duplicate request id");
            return false;
        }
        if (request.op.equals("cancel")) {
            handleCancel(request);
            return true;
        }
        AtomicBoolean flag = new AtomicBoolean();
        cancelFlags.put(request.id, flag);
        try {
            executor.execute(() -> runRequest(request, flag));
        } catch (RuntimeException e) {
            cancelFlags.remove(request.id);
            request.wipe();
            out.error(request.id, ErrorCode.INTERNAL, "worker is shutting down");
        }
        return true;
    }

    private void handleCancel(Request request) {
        try {
            long target = request.number("target");
            if (target <= 0) {
                throw WorkerException.protocol("target must be a positive request id");
            }
            AtomicBoolean flag = cancelFlags.get(target);
            if (flag != null) {
                flag.set(true);
            }
            out.ok(request.id, Map.of());
        } catch (WorkerException e) {
            out.error(request.id, e.code(), e.getMessage());
        } finally {
            request.wipe();
        }
    }

    private void runRequest(Request request, AtomicBoolean flag) {
        boolean exitAfter = false;
        try {
            if (closing.get()) {
                return;
            }
            OpContext ctx = new OpContext(request.id, flag, out);
            ctx.checkCancelled();
            Map<String, Object> result = dispatch(request, ctx);
            out.ok(request.id, result);
            exitAfter = request.op.equals("shutdown");
        } catch (WorkerException e) {
            out.error(request.id, e.code(), e.getMessage(), e.path());
            // shutdown closed every handle and has nothing left to retry.
            exitAfter = request.op.equals("shutdown") && e.code() == ErrorCode.WRITE_OUTCOME_UNKNOWN;
        } catch (Exception e) {
            LOG.warn("Request {} failed with {}", request.op, e.getClass().getSimpleName());
            WorkerException mapped = Errors.unexpected(e, null, request.op);
            out.error(request.id, mapped.code(), mapped.getMessage());
        } catch (Error e) {
            // Out of memory, stack overflow or a linkage problem. Report, clean up gracefully, exit 3.
            request.wipe();
            out.error(request.id, ErrorCode.INTERNAL, "unexpected internal error");
            closing.set(true);
            cancelFlags.values().forEach(f -> f.set(true));
            cleanupAll();
            exit.accept(Protocol.EXIT_INTERNAL);
            return;
        } finally {
            request.wipe();
            cancelFlags.remove(request.id);
        }
        if (exitAfter) {
            exit.accept(Protocol.EXIT_OK);
        }
    }

    private Map<String, Object> dispatch(Request r, OpContext ctx) throws WorkerException {
        return switch (r.op) {
            case "hello" -> hello();
            case "initialize" -> initialize(r);
            case "authenticate" -> authenticate(r);
            case "importTree" -> importTree(r, ctx);
            case "listTree" -> listTree(r, ctx);
            case "exportTree" -> exportTree(r, ctx);
            case "importFile" -> importFile(r, ctx);
            case "exportFile" -> exportFile(r, ctx);
            case "writeMetadata" -> writeMetadata(r);
            case "readMetadata" -> readMetadata(r);
            case "close" -> close(r);
            case "rewrapStage" -> rewrapStage(r);
            case "rewrapCommit" -> rewrapCommit(r);
            case "rewrapFinish" -> rewrapFinish(r);
            case "rewrapAbort" -> rewrapAbort(r);
            case "rewrapStatus" -> rewrapStatus(r);
            case "mount" -> mount(r);
            case "unmount" -> unmount(r);
            case "mountActivity" -> MountOps.activity(session(r));
            case "setReadOnly" -> MountOps.setReadOnly(session(r));
            case "auditVault" -> new VaultAudit(ctx).audit(session(r));
            case "shutdown" -> shutdown();
            default -> throw WorkerException.protocol("unknown op");
        };
    }

    // ---------------------------------------------------------------- operations

    private Map<String, Object> hello() {
        List<MountProviders.Selected> available = providers();
        List<String> names = new ArrayList<>();
        for (MountProviders.Selected s : available) {
            names.add(s.allowed().protocolName());
        }
        Map<String, Object> caps = new LinkedHashMap<>();
        caps.put("initialize", true);
        caps.put("authenticate", true);
        caps.put("importTree", true);
        caps.put("listTree", true);
        caps.put("exportTree", true);
        caps.put("rewrap", true);
        caps.put("importFile", true);
        caps.put("exportFile", true);
        caps.put("metadata", true);
        caps.put("mountRoot", true);
        caps.put("auditVault", true);
        caps.put("mountActivity", true);
        caps.put("failedWrites", true);
        caps.put("readOnlySwitch", true);
        caps.put("skipDamaged", true);
        caps.put("mount", !names.isEmpty());
        caps.put("mountProviders", names);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("protocolVersion", Protocol.VERSION);
        result.put("engine", "cryptomator-v8");
        result.put("engineVersion", "cryptofs " + BuildInfo.CRYPTOFS_VERSION);
        result.put("javaVersion", System.getProperty("java.version", "unknown"));
        result.put("capabilities", caps);
        return result;
    }

    private Map<String, Object> initialize(Request r) throws WorkerException {
        Path vaultDir = Fs.absolute(r.string("vaultDir"), "vaultDir");
        char[] password = Passwords.prepare(r.takeSecret("password"));
        try {
            String vaultId = vaults.initialize(vaultDir, password);
            return Map.of("engineVaultId", vaultId);
        } finally {
            Passwords.wipe(password);
        }
    }

    private Map<String, Object> authenticate(Request r) throws WorkerException {
        Path vaultDir = Fs.absolute(r.string("vaultDir"), "vaultDir");
        char[] password = Passwords.prepare(r.takeSecret("password"));
        VaultOps.Opened opened;
        try {
            opened = vaults.authenticate(vaultDir, password);
        } finally {
            Passwords.wipe(password);
        }
        String handle = newHandle();
        sessions.put(handle, new Session(handle, vaultDir, opened));
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("handle", handle);
        result.put("engineVaultId", opened.vaultId());
        if (opened.keyFileRestored()) {
            result.put("keyFileRestored", true);
        }
        return result;
    }

    private Map<String, Object> importTree(Request r, OpContext ctx) throws WorkerException {
        Session s = session(r);
        Path source = Fs.absolute(r.string("sourceRoot"), "sourceRoot");
        if (s.isMounted()) {
            throw new WorkerException(ErrorCode.ITEM_BUSY, "handle is mounted");
        }
        BasicFileAttributes attrs;
        try {
            Optional<BasicFileAttributes> found = Fs.attributes(source);
            if (found.isEmpty()) {
                throw new WorkerException(ErrorCode.INVALID_SELECTION, "sourceRoot doesn't exist");
            }
            attrs = found.get();
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_SOURCE, source.getParent(), "checking sourceRoot");
        }
        if (attrs.isOther() || attrs.isSymbolicLink()) {
            throw new WorkerException(ErrorCode.PATH_UNSAFE, "sourceRoot is a link, junction or reparse point");
        }
        if (!attrs.isDirectory()) {
            throw new WorkerException(ErrorCode.INVALID_SELECTION, "sourceRoot isn't a directory");
        }
        Path root = s.fs.getPath("/");
        try {
            if (!TreeOps.isEmptyDirectory(root)) {
                throw new WorkerException(ErrorCode.DESTINATION_EXISTS, "vault isn't empty");
            }
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.READ_VAULT, s.vaultDir, "checking the vault root");
        }
        return noticingStuckJobs(s, ctx, () -> new TreeOps(ctx)
                .copyTree(source, root, TreeOps.Direction.IMPORT, source, s.vaultDir));
    }

    private Map<String, Object> listTree(Request r, OpContext ctx) throws WorkerException {
        Session s = session(r);
        boolean hashes = r.bool("hashes", false);
        return noticingStuckJobs(s, ctx, () -> new TreeOps(ctx, s.sizes, r.bool("skipDamaged", false))
                .listTree(s.fs.getPath("/"), hashes, s.vaultDir));
    }

    private Map<String, Object> exportTree(Request r, OpContext ctx) throws WorkerException {
        Session s = session(r);
        Path dest = Fs.absolute(r.string("destRoot"), "destRoot");
        VaultOps.requireParentDirectory(dest, "destRoot");
        try {
            Files.createDirectory(dest);
        } catch (FileAlreadyExistsException e) {
            throw new WorkerException(ErrorCode.DESTINATION_EXISTS, "destRoot already exists");
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, dest.getParent(), "creating destRoot");
        }
        return noticingStuckJobs(s, ctx, () -> new TreeOps(ctx, s.sizes, r.bool("skipDamaged", false))
                .copyTree(s.fs.getPath("/"), dest, TreeOps.Direction.EXPORT, s.vaultDir, dest));
    }

    /** A walk of a tree. */
    @FunctionalInterface
    private interface Walk {
        Map<String, Object> run() throws WorkerException;
    }

    /** Runs {@code walk}, and marks the session when it left a file job stuck in storage. */
    private static Map<String, Object> noticingStuckJobs(Session s, OpContext ctx, Walk walk) throws WorkerException {
        try {
            return walk.run();
        } finally {
            s.stuck |= ctx.hasStuckJob();
        }
    }

    private Map<String, Object> close(Request r) throws WorkerException {
        Session s = session(r);
        if (s.isMounted()) {
            throw new WorkerException(ErrorCode.ITEM_BUSY, "handle is mounted");
        }
        closeSession(s);
        return Map.of();
    }

    private Map<String, Object> rewrapStage(Request r) throws WorkerException {
        Path vaultDir = Fs.absolute(r.string("vaultDir"), "vaultDir");
        String operationId = r.string("operationId");
        VaultOps.requireOperationId(operationId);
        char[] oldPassword = null;
        char[] newPassword = null;
        try {
            oldPassword = Passwords.prepare(r.takeSecret("oldPassword"));
            newPassword = Passwords.prepare(r.takeSecret("newPassword"));
            vaults.rewrapStage(vaultDir, operationId, oldPassword, newPassword);
            return Map.of();
        } finally {
            Passwords.wipe(oldPassword, newPassword);
        }
    }

    private Map<String, Object> rewrapCommit(Request r) throws WorkerException {
        Path vaultDir = Fs.absolute(r.string("vaultDir"), "vaultDir");
        String operationId = r.string("operationId");
        VaultOps.requireOperationId(operationId);
        char[] newPassword = Passwords.prepare(r.takeSecret("newPassword"));
        try {
            vaults.rewrapCommit(vaultDir, operationId, newPassword);
            return Map.of();
        } finally {
            Passwords.wipe(newPassword);
        }
    }

    private Map<String, Object> rewrapFinish(Request r) throws WorkerException {
        Path vaultDir = Fs.absolute(r.string("vaultDir"), "vaultDir");
        String operationId = r.string("operationId");
        VaultOps.requireOperationId(operationId);
        char[] newPassword = null;
        char[] oldPassword = null;
        try {
            newPassword = Passwords.prepare(r.takeSecret("newPassword"));
            oldPassword = Passwords.prepare(r.takeSecret("oldPassword"));
            boolean rejected = vaults.rewrapFinish(vaultDir, operationId, newPassword, oldPassword);
            return Map.of("oldPasswordRejected", rejected);
        } finally {
            Passwords.wipe(newPassword, oldPassword);
        }
    }

    private Map<String, Object> rewrapAbort(Request r) throws WorkerException {
        Path vaultDir = Fs.absolute(r.string("vaultDir"), "vaultDir");
        String operationId = r.string("operationId");
        VaultOps.requireOperationId(operationId);
        vaults.rewrapAbort(vaultDir, operationId);
        return Map.of();
    }

    private Map<String, Object> rewrapStatus(Request r) throws WorkerException {
        Path vaultDir = Fs.absolute(r.string("vaultDir"), "vaultDir");
        String operationId = r.string("operationId");
        VaultOps.requireOperationId(operationId);
        return vaults.rewrapStatus(vaultDir, operationId);
    }

    private Map<String, Object> mount(Request r) throws WorkerException {
        Session s = session(r);
        boolean readOnly = r.bool("readOnly", false);
        Map<String, Object> result = MountOps.mount(s, r.string("mountPoint"), readOnly, r.optionalString("volumeName"),
                r.optionalString("root"), providers());
        if (!readOnly) {
            VaultOps.refreshSpareBestEffort(s);
        }
        return result;
    }

    private Map<String, Object> importFile(Request r, OpContext ctx) throws WorkerException {
        return FileOps.importFile(session(r), r.string("sourceFile"), r.string("destPath"), ctx);
    }

    private Map<String, Object> exportFile(Request r, OpContext ctx) throws WorkerException {
        return FileOps.exportFile(session(r), r.string("srcPath"), r.string("destFile"), ctx);
    }

    private Map<String, Object> writeMetadata(Request r) throws WorkerException {
        return Metadata.write(session(r), r.string("path"), r.string("json"), random);
    }

    private Map<String, Object> readMetadata(Request r) throws WorkerException {
        return Metadata.read(session(r), r.string("path"));
    }

    private Map<String, Object> unmount(Request r) throws WorkerException {
        Session s = session(r);
        MountOps.UnmountStatus status = MountOps.unmount(s);
        return MountOps.unmountResult(s, status);
    }

    /**
     * Unmounts and closes every handle. A mount that stays answers {@code OPEN_HANDLES}, and the
     * worker keeps running. A handle whose mount is gone but whose last unmount couldn't confirm
     * that every change reached storage answers {@code WRITE_OUTCOME_UNKNOWN}, after every
     * handle was closed, and the worker exits as after a clean shutdown: nothing is left to
     * retry. A handle with failed writes is closed like any other: its count was in the
     * {@code unmount} answers.
     */
    private Map<String, Object> shutdown() throws WorkerException {
        boolean allUnmounted = true;
        boolean writeStateUnknown = false;
        for (Session s : new ArrayList<>(sessions.values())) {
            if (s.isMounted()) {
                MountOps.unmount(s);
                if (s.isMounted()) {
                    allUnmounted = false;
                    continue;
                }
            }
            writeStateUnknown |= s.writeStateUnknown;
            closeSessionQuietly(s);
        }
        if (!allUnmounted) {
            throw new WorkerException(ErrorCode.OPEN_HANDLES, "a mount is still in use");
        }
        if (writeStateUnknown) {
            // runRequest exits after this answer.
            throw new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN,
                    "a mount ended, but not every change could be confirmed on storage");
        }
        return Map.of();
    }

    // ---------------------------------------------------------------- helpers

    private Session session(Request r) throws WorkerException {
        String handle = r.string("handle");
        if (!HANDLE.matcher(handle).matches()) {
            throw WorkerException.protocol("invalid handle");
        }
        Session s = sessions.get(handle);
        if (s == null) {
            throw WorkerException.protocol("unknown handle");
        }
        return s;
    }

    private String newHandle() {
        byte[] bytes = new byte[16];
        String handle;
        do {
            random.nextBytes(bytes);
            handle = HEX.formatHex(bytes);
        } while (sessions.containsKey(handle));
        return handle;
    }

    private List<MountProviders.Selected> providers() {
        if (providers == null) {
            providers = List.copyOf(MountProviders.discover());
        }
        return providers;
    }

    private void closeSession(Session s) throws WorkerException {
        sessions.remove(s.handle);
        if (s.stuck) {
            // Closing would wait for the job that storage never answered. The key goes with the
            // process, which the client ends next.
            throw new WorkerException(ErrorCode.NETWORK_UNAVAILABLE, "storage stopped responding, so the vault wasn't closed");
        }
        try {
            s.fs.close();
        } catch (IOException e) {
            throw Errors.io(e, Errors.Step.WRITE, s.vaultDir, "closing the vault");
        } catch (RuntimeException e) {
            throw new WorkerException(ErrorCode.WRITE_OUTCOME_UNKNOWN, "closing the vault failed");
        }
    }

    private void closeSessionQuietly(Session s) {
        try {
            closeSession(s);
        } catch (WorkerException e) {
            LOG.warn("Closing a vault failed: {}", e.code());
        }
    }

    /**
     * Graceful cleanup of every session. Mounts are retried every 10 seconds until a graceful
     * unmount succeeds. Never forces. Runs on the executor thread.
     */
    private void cleanupAll() {
        for (Session s : new ArrayList<>(sessions.values())) {
            while (s.isMounted()) {
                MountOps.UnmountStatus status = MountOps.unmount(s);
                if (!s.isMounted()) {
                    break;
                }
                LOG.warn("Unmount not possible yet ({}), retrying in {} s", status.wire, unmountRetryMillis / 1000);
                try {
                    Thread.sleep(unmountRetryMillis);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    LOG.warn("Interrupted while waiting to unmount. The mount stays in place.");
                    return;
                }
            }
            closeSessionQuietly(s);
        }
    }

    /** Stops taking requests, cancels running work, cleans up gracefully, and returns {@code code}. */
    private int finish(int code) {
        closing.set(true);
        cancelFlags.values().forEach(f -> f.set(true));
        Future<?> cleanup;
        try {
            cleanup = executor.submit(this::cleanupAll);
        } catch (RuntimeException e) {
            return code;
        }
        try {
            cleanup.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException e) {
            LOG.warn("Cleanup failed with {}", e.getCause().getClass().getSimpleName());
        }
        executor.shutdown();
        try {
            executor.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return code;
    }
}
