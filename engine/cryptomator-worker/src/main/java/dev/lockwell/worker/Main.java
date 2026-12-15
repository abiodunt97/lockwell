package dev.lockwell.worker;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedOutputStream;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

/**
 * Lockwell engine worker entry point. Takes no arguments. Requests arrive on stdin and
 * responses leave on stdout, one JSON object per line (docs/engine-worker-protocol.md).
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) {
        // Keep a private handle on the real stdout and point System.out at stderr, so nothing
        // a library prints can ever corrupt the protocol channel.
        OutputStream stdout = new BufferedOutputStream(new FileOutputStream(FileDescriptor.out), 64 * 1024);
        System.setOut(System.err);
        // Never load mount providers from a plugin directory. Only bundled providers are used.
        System.clearProperty("cryptomator.pluginDir");
        Logger log = LoggerFactory.getLogger(Main.class);
        Thread.setDefaultUncaughtExceptionHandler((thread, error) ->
                log.warn("Uncaught {} in thread {}", error.getClass().getSimpleName(), thread.getName()));
        // Before the first request: from then on this process holds passwords and keys.
        Hardening.keepSecretsOutOfDumps(log);
        Hardening.endAfterTheController(log);

        Protocol protocol = new Protocol(stdout);
        if (args.length != 0) {
            protocol.error(0, ErrorCode.PROTOCOL, "the worker takes no command line arguments");
            System.exit(Protocol.EXIT_PROTOCOL);
            return;
        }
        SecureRandom random;
        try {
            random = SecureRandom.getInstanceStrong();
        } catch (NoSuchAlgorithmException e) {
            protocol.error(0, ErrorCode.INTERNAL, "no strong random number generator");
            System.exit(Protocol.EXIT_INTERNAL);
            return;
        }
        Worker worker = new Worker(new FileInputStream(FileDescriptor.in), protocol, System::exit, random,
                Worker.UNMOUNT_RETRY_MILLIS);
        int code = worker.run();
        System.exit(code);
    }
}
