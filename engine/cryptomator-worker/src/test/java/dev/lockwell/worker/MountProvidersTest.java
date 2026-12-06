package dev.lockwell.worker;

import org.cryptomator.integrations.mount.MountCapability;
import org.cryptomator.integrations.mount.MountService;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.List;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MountProvidersTest {

    private static final String WINFSP = "org.cryptomator.frontend.fuse.mount.WinFspMountProvider";
    private static final String WINFSP_NETWORK = "org.cryptomator.frontend.fuse.mount.WinFspNetworkMountProvider";
    private static final String MACFUSE = "org.cryptomator.frontend.fuse.mount.MacFuseMountProvider";
    private static final String FUSET = "org.cryptomator.frontend.fuse.mount.FuseTMountProvider";
    private static final String LINUX = "org.cryptomator.frontend.fuse.mount.LinuxFuseMountProvider";
    private static final String WEBDAV = "org.cryptomator.frontend.webdav.mount.WindowsMounter";

    private static MountProviders.Probe probe(String className, boolean supported, MountCapability... caps) {
        Set<MountCapability> set = caps.length == 0 ? EnumSet.noneOf(MountCapability.class) : EnumSet.of(caps[0], caps);
        return new MountProviders.Probe(className, () -> set, () -> supported);
    }

    private static List<String> names(List<MountProviders.Allowed> allowed) {
        return allowed.stream().map(MountProviders.Allowed::protocolName).toList();
    }

    @Test
    void onlyLocalWinFspIsAllowedOnWindows() {
        List<MountProviders.Allowed> chosen = MountProviders.select(List.of(
                probe(WINFSP_NETWORK, true, MountCapability.LOOPBACK_HOST_NAME),
                probe(WEBDAV, true),
                probe(WINFSP, true, MountCapability.MOUNT_AS_DRIVE_LETTER)), MountProviders.Os.WINDOWS);
        assertEquals(List.of("WinFsp"), names(chosen));
    }

    @Test
    void networkWinFspIsRefusedEvenWithoutLoopbackCapability() {
        // Exact class names only: the subclass doesn't inherit the parent's place on the allowlist.
        assertTrue(MountProviders.select(List.of(probe(WINFSP_NETWORK, true)), MountProviders.Os.WINDOWS).isEmpty());
        assertTrue(MountProviders.allowedFor(WINFSP_NETWORK, MountProviders.Os.WINDOWS).isEmpty());
    }

    @Test
    void providerWithLoopbackCapabilityIsRefused() {
        assertTrue(MountProviders.select(List.of(probe(WINFSP, true, MountCapability.LOOPBACK_PORT)),
                MountProviders.Os.WINDOWS).isEmpty());
    }

    @Test
    void unsupportedProvidersAreSkipped() {
        assertTrue(MountProviders.select(List.of(probe(WINFSP, false)), MountProviders.Os.WINDOWS).isEmpty());
    }

    @Test
    void providerForAnotherOsIsSkipped() {
        assertTrue(MountProviders.select(List.of(probe(LINUX, true)), MountProviders.Os.WINDOWS).isEmpty());
        assertTrue(MountProviders.select(List.of(probe(WINFSP, true)), MountProviders.Os.LINUX).isEmpty());
        assertTrue(MountProviders.select(List.of(probe(WINFSP, true)), MountProviders.Os.OTHER).isEmpty());
    }

    @Test
    void fuseTIsNotAllowedByDefault() {
        // FUSE-T serves the mount through a local loopback server (plan section 4.4). It stays
        // off unless explicitly opted in, which needs a product decision.
        assertEquals(List.of("macFUSE"), names(MountProviders.select(List.of(probe(FUSET, true), probe(MACFUSE, true)),
                MountProviders.Os.MAC)));
        assertTrue(MountProviders.select(List.of(probe(FUSET, true)), MountProviders.Os.MAC).isEmpty());
        assertTrue(MountProviders.allowedFor(FUSET, MountProviders.Os.MAC).isEmpty());
        assertFalse(MountProviders.fuseTOptedIn(), "the opt-in is off in a normal run");
    }

    @Test
    void macFuseIsPreferredOverOptedInFuseT() {
        List<MountProviders.Allowed> chosen = MountProviders.select(List.of(probe(FUSET, true), probe(MACFUSE, true)),
                MountProviders.Os.MAC, true);
        assertEquals(List.of("macFUSE", "FUSE-T"), names(chosen));
        assertTrue(MountProviders.allowedFor(FUSET, MountProviders.Os.MAC, true).isPresent());
        // The opt-in never widens the list on other systems or for other classes.
        assertTrue(MountProviders.select(List.of(probe(FUSET, true)), MountProviders.Os.LINUX, true).isEmpty());
        assertTrue(MountProviders.allowedFor(WINFSP_NETWORK, MountProviders.Os.WINDOWS, true).isEmpty());
    }

    @Test
    void failingAvailabilityCheckIsTreatedAsUnavailable() {
        MountProviders.Probe broken = new MountProviders.Probe(LINUX, () -> EnumSet.of(MountCapability.MOUNT_FLAGS),
                () -> { throw new IllegalStateException("boom"); });
        assertTrue(MountProviders.select(List.of(broken), MountProviders.Os.LINUX).isEmpty());
    }

    @Test
    void availabilityIsCheckedOnlyForAllowedClasses() {
        AtomicInteger calls = new AtomicInteger();
        MountProviders.Probe counted = new MountProviders.Probe(WEBDAV, () -> Set.of(), () -> calls.incrementAndGet() > 0);
        MountProviders.select(List.of(counted), MountProviders.Os.WINDOWS);
        assertEquals(0, calls.get());
    }

    @Test
    void sanitizeFlagsRemovesOptionsThatExposeTheMount() {
        assertEquals("-oauto_unmount -ouid=1000 -ogid=1000 -oattr_timeout=5",
                MountProviders.sanitizeFlags("-oauto_unmount -ouid=1000 -ogid=1000 -oattr_timeout=5"));
        assertEquals("-oauto_unmount", MountProviders.sanitizeFlags("-oauto_unmount -oallow_other"));
        assertEquals("-oro,uid=5", MountProviders.sanitizeFlags("-oro,allow_other,uid=5,allow_root"));
        assertEquals("", MountProviders.sanitizeFlags("-oallow_other"));
        assertEquals("-ouid=-1 -ogid=-1", MountProviders.sanitizeFlags("-ouid=-1 -ogid=-1"));
        assertEquals("", MountProviders.sanitizeFlags(null));
        assertFalse(MountProviders.sanitizeFlags(" -oALLOW_OTHER  -ovolname=x").toLowerCase().contains("allow_other"));
    }

    @Test
    void macFuseMountsThroughFskitFromMacOs154() {
        assertTrue(MountProviders.macFuseUsesFskit("26.7.1"));
        assertTrue(MountProviders.macFuseUsesFskit("15.4"));
        assertTrue(MountProviders.macFuseUsesFskit("16.0"));
        assertFalse(MountProviders.macFuseUsesFskit("15.3.2"));
        assertFalse(MountProviders.macFuseUsesFskit("14.7"));
        assertFalse(MountProviders.macFuseUsesFskit("not a version"));
        assertFalse(MountProviders.macFuseUsesFskit(null));
        assertEquals("-ovolname=Lockwell,auto_xattr -obackend=fskit",
                MountProviders.withBackend("-ovolname=Lockwell,auto_xattr,backend=kext", "fskit"));
        assertEquals("-oumask=0077 -obackend=fskit",
                MountProviders.withBackend(MountProviders.withUmask("-oallow_other", "0077"), "fskit"));
    }

    @Test
    void withUmaskReplacesAnyMaskAndKeepsTheRest() {
        assertEquals("-ouid=-1 -ogid=-1 -oumask=0077", MountProviders.withUmask("-ouid=-1 -ogid=-1", "0077"));
        assertEquals("-ouid=-1,ro -oumask=0277", MountProviders.withUmask("-ouid=-1,umask=0000,ro", "0277"));
        assertEquals("-oumask=0077", MountProviders.withUmask("-oUMASK=0 -oallow_other", "0077"));
        assertEquals("-oumask=0077", MountProviders.withUmask(null, "0077"));
    }

    @Test
    void bundledProvidersAreTheExpectedOnes() {
        Set<String> bundled = ServiceLoader.load(MountService.class, MountProviders.class.getClassLoader()).stream()
                .map(p -> p.type().getName()).collect(Collectors.toSet());
        assertEquals(Set.of(WINFSP, WINFSP_NETWORK, MACFUSE, FUSET, LINUX), bundled);
    }

    @Test
    void discoveryOnThisMachineMatchesWinFspInstallState() {
        // WinFsp isn't installed on the development machine, so nothing may be reported here.
        List<MountProviders.Selected> found = MountProviders.discover();
        boolean winFspDll = Files.exists(Path.of("C:\\Program Files (x86)\\WinFsp\\bin\\winfsp-x64.dll"));
        if (MountProviders.Os.current() == MountProviders.Os.WINDOWS && !winFspDll) {
            assertTrue(found.isEmpty(), "no provider may be reported without WinFsp");
        }
        for (MountProviders.Selected s : found) {
            assertTrue(MountProviders.allowedFor(s.service().getClass().getName(), MountProviders.Os.current()).isPresent());
        }
    }
}
