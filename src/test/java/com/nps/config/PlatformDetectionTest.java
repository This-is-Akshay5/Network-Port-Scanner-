package com.nps.config;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Platform detection must never confuse Darwin with Windows. */
class PlatformDetectionTest {

    @Test
    void darwinIsMacAndNotWindows() {
        PlatformInfo mac = new PlatformInfo("Mac OS X", "15.1", "aarch64", "21.0.1", "Temurin");
        assertTrue(mac.isMac());
        assertFalse(mac.isWindows());
        assertFalse(mac.isLinux());
    }

    @Test
    void darwinKernelStringIsMacAndNotWindows() {
        // "Darwin" contains the letters "win"; a substring test used to classify
        // it as Windows.
        PlatformInfo darwin = new PlatformInfo("Darwin", "24.0.0", "x86_64", "21", "Temurin");
        assertTrue(darwin.isMac());
        assertFalse(darwin.isWindows());
    }

    @Test
    void windowsIsWindowsOnly() {
        PlatformInfo windows = new PlatformInfo("Windows 11", "10.0", "amd64", "21", "Temurin");
        assertTrue(windows.isWindows());
        assertFalse(windows.isMac());
        assertFalse(windows.isLinux());

        PlatformInfo server = new PlatformInfo("Windows Server 2022", "10.0", "amd64", "21", "T");
        assertTrue(server.isWindows());
    }

    @Test
    void linuxIsLinuxOnly() {
        PlatformInfo linux = new PlatformInfo("Linux", "6.8.0", "aarch64", "21", "Temurin");
        assertTrue(linux.isLinux());
        assertFalse(linux.isWindows());
        assertFalse(linux.isMac());
    }

    @Test
    void architectureDetectionCoversAppleSiliconAndIntel() {
        assertTrue(new PlatformInfo("Mac OS X", "15", "aarch64", "21", "T").isArm());
        assertTrue(new PlatformInfo("Mac OS X", "15", "arm64", "21", "T").isArm());
        assertFalse(new PlatformInfo("Mac OS X", "15", "x86_64", "21", "T").isArm());
        assertFalse(new PlatformInfo("Windows 11", "10", "amd64", "21", "T").isArm());
    }

    /**
     * Builds the expected path the same way the production code does: the base
     * directory is made absolute with the host file system provider, then the
     * platform segments are appended. Without this the test asserts a drive-less
     * path such as {@code \Users\example\...} and fails on Windows, where the
     * absolute form is {@code D:\Users\example\...}. The assertions still check
     * the exact directory segments that each platform must select.
     */
    private static Path under(Path base, String... segments) {
        Path path = base.toAbsolutePath().normalize();
        for (String segment : segments) {
            path = path.resolve(segment);
        }
        return path;
    }

    @Test
    void dataDirectoryFollowsTheDetectedMacPlatform() {
        Path home = Path.of("/Users/example");
        Path mac = PlatformInfo.dataDirectory(home, "Mac OS X", null, null, null);
        assertEquals(under(home, "Library", "Application Support", "NPS"), mac);
        assertEquals("NPS", mac.getFileName().toString());
        assertEquals("Application Support", mac.getParent().getFileName().toString());
        assertFalse(mac.toString().contains("AppData"));

        // A Darwin kernel string must select the same macOS directory.
        assertEquals(mac, PlatformInfo.dataDirectory(home, "Darwin", null, null, null));
    }

    @Test
    void dataDirectoryUsesAppDataOnWindows() {
        Path home = Path.of("/Users/example");
        Path appData = Path.of("C:/Users/example/AppData/Roaming");

        Path fromAppData = PlatformInfo.dataDirectory(home, "Windows 11",
                appData.toString(), null, null);
        assertEquals(under(appData, "NPS"), fromAppData);
        assertEquals("NPS", fromAppData.getFileName().toString());

        // No APPDATA in the environment: the per-user profile is used instead.
        assertEquals(under(home, "AppData", "Roaming", "NPS"),
                PlatformInfo.dataDirectory(home, "Windows Server 2022", null, null, null));
    }

    @Test
    void dataDirectoryUsesTheXdgDirectoryOnLinux() {
        Path home = Path.of("/home/example");
        assertEquals(under(home, ".local", "share", "nps"),
                PlatformInfo.dataDirectory(home, "Linux", null, null, null));
        assertEquals(under(Path.of("/var/data"), "nps"),
                PlatformInfo.dataDirectory(home, "Linux", null, "/var/data", null));
    }

    @Test
    void npsHomeOverridesThePlatformDirectory() {
        Path home = Path.of("/Users/example");
        Path expected = under(Path.of("/tmp/nps-home"));
        for (String os : new String[]{"Mac OS X", "Windows 11", "Linux"}) {
            assertEquals(expected, PlatformInfo.dataDirectory(home, os,
                    "C:/Users/example/AppData/Roaming", "/var/data", "/tmp/nps-home"), os);
        }
        // A blank override is ignored, not treated as the current directory.
        assertEquals(under(home, "Library", "Application Support", "NPS"),
                PlatformInfo.dataDirectory(home, "Mac OS X", null, null, "  "));
    }
}
