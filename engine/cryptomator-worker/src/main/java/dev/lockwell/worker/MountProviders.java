package dev.lockwell.worker;

import org.cryptomator.integrations.mount.MountCapability;
import org.cryptomator.integrations.mount.MountService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Finds the mount providers the worker may use (protocol section 4.11, plan section 4.4).
 *
 * <p>Only providers bundled in the worker jar are considered: they are loaded with
 * {@link ServiceLoader} and the worker's own class loader. {@code MountService.get()} isn't
 * used, because upstream {@code IntegrationsLoader} also loads jars from a directory named by
 * the {@code cryptomator.pluginDir} system property.
 *
 * <p>Providers are matched by exact class name against an allowlist of local, single-user
 * providers. A subclass never matches: {@code WinFspNetworkMountProvider} extends
 * {@code WinFspMountProvider} but is a network (UNC) mount and is refused. WebDAV providers
 * aren't bundled and would be refused anyway. Providers that advertise loopback host or port
 * capabilities are refused too. FUSE-T is on the list only behind an explicit opt-in that is
 * off by default ({@link #FUSE_T_OPT_IN_PROPERTY}): it serves mounts through a local loopback
 * server without advertising a loopback capability.
 */
final class MountProviders {

    private static final Logger LOG = LoggerFactory.getLogger(MountProviders.class);

    enum Os {
        WINDOWS, MAC, LINUX, OTHER;

        static Os current() {
            String name = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
            if (name.startsWith("windows")) {
                return WINDOWS;
            }
            if (name.startsWith("mac")) {
                return MAC;
            }
            if (name.startsWith("linux")) {
                return LINUX;
            }
            return OTHER;
        }
    }

    /**
     * One allowed provider, in order of preference. {@code optIn} providers are used only when
     * {@link #FUSE_T_OPT_IN_PROPERTY} is set to {@code true}.
     */
    record Allowed(String className, String protocolName, Os os, boolean optIn) {
    }

    /**
     * JVM system property that allows the FUSE-T provider. Off by default and never set by the
     * Rust client. FUSE-T's default mount flags select its SMB backend, which serves the mount
     * through a local loopback server, and plan section 4.4 forbids a localhost endpoint by
     * default. Turning it on needs a product decision (protocol section 4.11).
     */
    static final String FUSE_T_OPT_IN_PROPERTY = "lockwell.mount.allowFuseT";

    static final List<Allowed> ALLOWED = List.of(
            new Allowed("org.cryptomator.frontend.fuse.mount.WinFspMountProvider", "WinFsp", Os.WINDOWS, false),
            new Allowed("org.cryptomator.frontend.fuse.mount.MacFuseMountProvider", "macFUSE", Os.MAC, false),
            new Allowed("org.cryptomator.frontend.fuse.mount.FuseTMountProvider", "FUSE-T", Os.MAC, true),
            new Allowed("org.cryptomator.frontend.fuse.mount.LinuxFuseMountProvider", "FUSE", Os.LINUX, false));

    private static final Set<MountCapability> NETWORK_CAPABILITIES =
            Set.of(MountCapability.LOOPBACK_HOST_NAME, MountCapability.LOOPBACK_PORT);

    /** Mount options that would expose the mount to other users. Never passed. */
    private static final Set<String> FORBIDDEN_OPTIONS = Set.of("allow_other", "allow_root");

    private static final Pattern FLAG_SPLIT = Pattern.compile("\\s++-");

    private MountProviders() {
    }

    /** A provider candidate as seen before instantiation, for selection and tests. */
    record Probe(String className, Supplier<Set<MountCapability>> capabilities, BooleanSupplier supported) {
    }

    /** A usable provider. */
    record Selected(Allowed allowed, MountService service) {
    }

    /** True only when the FUSE-T opt-in property is set to {@code true} for this JVM. */
    static boolean fuseTOptedIn() {
        return Boolean.getBoolean(FUSE_T_OPT_IN_PROPERTY);
    }

    /** The allowlist entry for {@code className} on {@code os}, with opt-in providers left out. */
    static Optional<Allowed> allowedFor(String className, Os os) {
        return allowedFor(className, os, false);
    }

    static Optional<Allowed> allowedFor(String className, Os os, boolean fuseTOptIn) {
        return ALLOWED.stream()
                .filter(a -> a.className().equals(className) && a.os() == os && (!a.optIn() || fuseTOptIn))
                .findFirst();
    }

    /** {@link #select(List, Os, boolean)} without opt-in providers. */
    static List<Allowed> select(List<Probe> probes, Os os) {
        return select(probes, os, false);
    }

    /**
     * Pure selection logic: keeps allowlisted classes for {@code os} that report themselves
     * supported and advertise no network capability, ordered by preference.
     */
    static List<Allowed> select(List<Probe> probes, Os os, boolean fuseTOptIn) {
        List<Allowed> result = new ArrayList<>();
        for (Probe probe : probes) {
            Optional<Allowed> allowed = allowedFor(probe.className(), os, fuseTOptIn);
            if (allowed.isEmpty() || result.contains(allowed.get())) {
                continue;
            }
            try {
                Set<MountCapability> caps = probe.capabilities().get();
                if (caps.stream().anyMatch(NETWORK_CAPABILITIES::contains)) {
                    continue;
                }
                if (!probe.supported().getAsBoolean()) {
                    continue;
                }
            } catch (RuntimeException | LinkageError e) {
                LOG.warn("Mount provider check failed: {}", allowed.get().protocolName());
                continue;
            }
            result.add(allowed.get());
        }
        result.sort(Comparator.comparingInt(ALLOWED::indexOf));
        return result;
    }

    /** Providers bundled with the worker that are allowed and available on this machine. */
    static List<Selected> discover() {
        Os os = Os.current();
        boolean fuseTOptIn = fuseTOptedIn();
        if (fuseTOptIn) {
            LOG.warn("FUSE-T is allowed by {}. It serves mounts through a local loopback server.", FUSE_T_OPT_IN_PROPERTY);
        }
        List<Selected> result = new ArrayList<>();
        ServiceLoader<MountService> loader = ServiceLoader.load(MountService.class, MountProviders.class.getClassLoader());
        List<ServiceLoader.Provider<MountService>> providers = new ArrayList<>();
        try {
            loader.stream().forEach(providers::add);
        } catch (java.util.ServiceConfigurationError e) {
            LOG.warn("Mount provider discovery failed");
            return result;
        }
        for (ServiceLoader.Provider<MountService> provider : providers) {
            String className = provider.type().getName();
            if (allowedFor(className, os, fuseTOptIn).isEmpty()) {
                continue;
            }
            MountService service;
            try {
                service = provider.get();
            } catch (java.util.ServiceConfigurationError | RuntimeException | LinkageError e) {
                LOG.warn("Mount provider can't be loaded: {}", className);
                continue;
            }
            List<Allowed> chosen = select(List.of(new Probe(className, service::capabilities, service::isSupported)), os,
                    fuseTOptIn);
            if (!chosen.isEmpty()) {
                result.add(new Selected(chosen.getFirst(), service));
            }
        }
        result.sort(Comparator.comparingInt(s -> ALLOWED.indexOf(s.allowed())));
        if (os == Os.MAC && macFuseUsesFskit(System.getProperty("os.version"))
                && MacFuseMount.moduleEnabled().equals(Optional.of(false))) {
            LOG.info("macFUSE's file system extension is turned off in System Settings");
            result.removeIf(s -> s.allowed().protocolName().equals("macFUSE"));
        }
        return result;
    }

    /**
     * {@code flags} with any {@code umask} option replaced by {@code -oumask=<mask>}. WinFsp sets
     * the permissions of every item on the mount from it.
     */
    static String withUmask(String flags, String mask) {
        return withOption(flags, "umask", mask);
    }

    /**
     * {@code flags} with any {@code backend} option replaced by {@code -obackend=<backend>}.
     * macFUSE 5 reads it: {@code fskit} mounts through Apple's FSKit, without a kernel extension.
     */
    static String withBackend(String flags, String backend) {
        return withOption(flags, "backend", backend);
    }

    /**
     * Whether macFUSE should mount through FSKit on this macOS release. FSKit file systems
     * work from macOS 15.4. Its kernel extension needs reduced security on Apple Silicon, which
     * Lockwell never asks for, so FSKit is used wherever it exists.
     */
    static boolean macFuseUsesFskit(String osVersion) {
        String[] parts = osVersion == null ? new String[0] : osVersion.trim().split("\\.");
        try {
            int major = parts.length > 0 ? Integer.parseInt(parts[0]) : 0;
            int minor = parts.length > 1 ? Integer.parseInt(parts[1]) : 0;
            return major > 15 || (major == 15 && minor >= 4);
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /** {@code flags}, sanitised, with any {@code key} option replaced by {@code -o<key>=<value>}. */
    private static String withOption(String flags, String key, String value) {
        String prefix = key + "=";
        List<String> kept = new ArrayList<>();
        for (String part : sanitizeFlags(flags).split(" ")) {
            if (part.isBlank()) {
                continue;
            }
            if (part.startsWith("-o")) {
                List<String> options = new ArrayList<>();
                for (String option : part.substring(2).split(",")) {
                    if (!option.trim().toLowerCase(Locale.ROOT).startsWith(prefix)) {
                        options.add(option);
                    }
                }
                if (!options.isEmpty()) {
                    kept.add("-o" + String.join(",", options));
                }
            } else {
                kept.add(part);
            }
        }
        kept.add("-o" + prefix + value);
        return String.join(" ", kept);
    }

    static String sanitizeFlags(String flags) {
        if (flags == null || flags.isBlank()) {
            return "";
        }
        List<String> kept = new ArrayList<>();
        for (String part : FLAG_SPLIT.split(" " + flags.trim())) {
            if (part.isBlank()) {
                continue;
            }
            String flag = "-" + part.trim();
            if (flag.startsWith("-o")) {
                List<String> options = new ArrayList<>();
                for (String option : flag.substring(2).split(",")) {
                    String key = option.contains("=") ? option.substring(0, option.indexOf('=')) : option;
                    if (!option.isBlank() && !FORBIDDEN_OPTIONS.contains(key.trim().toLowerCase(Locale.ROOT))) {
                        options.add(option.trim());
                    }
                }
                if (!options.isEmpty()) {
                    kept.add("-o" + String.join(",", options));
                }
            } else {
                kept.add(flag);
            }
        }
        return String.join(" ", kept);
    }
}
