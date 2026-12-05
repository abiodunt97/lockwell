package dev.lockwell.worker;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/** Versions recorded at build time from the Maven properties. */
final class BuildInfo {

    static final String WORKER_VERSION;
    static final String CRYPTOFS_VERSION;

    static {
        Properties props = new Properties();
        try (InputStream in = BuildInfo.class.getResourceAsStream("build.properties")) {
            if (in != null) {
                props.load(in);
            }
        } catch (IOException ignored) {
            // Fall back to "unknown" below.
        }
        WORKER_VERSION = clean(props.getProperty("worker.version"));
        CRYPTOFS_VERSION = clean(props.getProperty("cryptofs.version"));
    }

    private BuildInfo() {
    }

    private static String clean(String value) {
        return value == null || value.isBlank() || value.startsWith("${") ? "unknown" : value.trim();
    }
}
