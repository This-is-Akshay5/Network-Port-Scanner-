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

    @Test
    void dataDirectoryFollowsTheDetectedPlatform() {
        Path home = Path.of("/Users/example");
        assertEquals(Path.of("/Users/example/Library/Application Support/NPS"),
                PlatformInfo.dataDirectory(home, "Mac OS X", null, null, null));
        assertEquals(Path.of("/Users/example/Library/Application Support/NPS"),
                PlatformInfo.dataDirectory(home, "Darwin", null, null, null));
        assertEquals(Path.of("C:/Users/example/AppData/Roaming").toAbsolutePath().normalize()
                        .resolve("NPS"),
                PlatformInfo.dataDirectory(home, "Windows 11", "C:/Users/example/AppData/Roaming",
                        null, null));
        assertEquals(Path.of("/home/example/.local/share/nps"),
                PlatformInfo.dataDirectory(Path.of("/home/example"), "Linux", null, null, null));
        assertEquals(Path.of("/tmp/nps-home"),
                PlatformInfo.dataDirectory(home, "Linux", null, null, "/tmp/nps-home"));
    }
}
