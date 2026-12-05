package com.nps.config;

import com.nps.exceptions.NpsException;
import com.nps.models.DiscoveryMode;
import com.nps.models.IpPreference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AppConfigTest {

    @Test
    void defaultsAreValidAndConservative() {
        AppConfig config = AppConfig.defaults();
        assertTrue(config.timeoutMs() >= 100);
        assertTrue(config.threads() > 0 && config.threads() <= 1024);
        assertTrue(config.rate() >= 0);
        assertTrue(config.maxTargets() > 0);
        assertTrue(config.databasePath().isAbsolute());
        assertTrue(config.outputDirectory().isAbsolute());
        assertEquals("auto", config.colorMode());
        assertEquals("warn", config.logLevel());
        assertTrue(config.interfaceName() == null);
        assertEquals(500_000L, config.maxProbes());
    }

    @Test
    void rejectsInvalidValues() {
        assertThrows(IllegalArgumentException.class, () -> AppConfig.defaults()
                .withColorMode("rainbow"));
        assertThrows(IllegalArgumentException.class, () -> new AppConfig(-1, 2000, 10, 1, 100,
                "common", "tcp-connect", DiscoveryMode.PING, IpPreference.AUTO, 32,
                Path.of("out"), Path.of("db"), "auto", "warn", null, 5000, 500_000L));
        assertThrows(IllegalArgumentException.class, () -> new AppConfig(1000, 2000, 0, 1, 100,
                "common", "tcp-connect", DiscoveryMode.PING, IpPreference.AUTO, 32,
                Path.of("out"), Path.of("db"), "auto", "warn", null, 5000, 500_000L));
        assertThrows(IllegalArgumentException.class, () -> new AppConfig(1000, 2000, 10, -1, 100,
                "common", "tcp-connect", DiscoveryMode.PING, IpPreference.AUTO, 32,
                Path.of("out"), Path.of("db"), "auto", "warn", null, 5000, 500_000L));
        assertThrows(IllegalArgumentException.class, () -> new AppConfig(1000, 2000, 10, 1, -5,
                "common", "tcp-connect", DiscoveryMode.PING, IpPreference.AUTO, 32,
                Path.of("out"), Path.of("db"), "auto", "warn", null, 5000, 500_000L));
        assertThrows(IllegalArgumentException.class, () -> new AppConfig(1000, 2000, 10, 1, 100,
                "common", "made-up-scan", DiscoveryMode.PING, IpPreference.AUTO, 32,
                Path.of("out"), Path.of("db"), "auto", "warn", null, 5000, 500_000L));
        assertThrows(IllegalArgumentException.class, () -> AppConfig.defaults()
                .withLogLevel("verbose"));
    }

    @Test
    void savesOwnerOnlyAndRefusesSymlinkedConfiguration(@TempDir Path temp) throws Exception {
        Path file = temp.resolve("config.properties");
        ConfigStore store = new ConfigStore(file);
        store.save(AppConfig.defaults());
        assertTrue(Files.isRegularFile(file));
        if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(
                    Files.getPosixFilePermissions(file)));
        }

        org.junit.jupiter.api.Assumptions.assumeFalse(
                System.getProperty("os.name", "").toLowerCase().contains("win"),
                "creating symbolic links needs extra Windows privileges");
        Path decoy = temp.resolve("decoy.properties");
        Files.writeString(decoy, "rate=1\n");
        Path link = temp.resolve("linked.properties");
        Files.createSymbolicLink(link, decoy);
        NpsException error = assertThrows(NpsException.class,
                () -> new ConfigStore(link).save(AppConfig.defaults()));
        assertTrue(error.getMessage().contains("symbolic link"), error.getMessage());
        assertEquals("rate=1\n", Files.readString(decoy),
                "the symbolic link target must not be modified");
    }

    @Test
    void propertiesRoundTrip() {
        AppConfig original = AppConfig.defaults()
                .withColorMode("never")
                .withLogLevel("info")
                .withInterface("en0");
        Properties properties = original.toProperties();
        assertEquals("500", properties.getProperty("rate"));
        assertEquals("en0", properties.getProperty("interface"));
        AppConfig rebuilt = AppConfig.fromProperties(properties, AppConfig.defaults());
        assertEquals(original, rebuilt);
    }

    @Test
    void invalidPropertyIsRejectedWithKeyName() {
        Properties properties = AppConfig.defaults().toProperties();
        properties.setProperty("threads", "many");
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> AppConfig.fromProperties(properties, AppConfig.defaults()));
        assertTrue(error.getMessage().contains("threads"));
    }

    @Test
    void storeSavesLoadsAndResets(@TempDir Path temp) throws java.io.IOException {
        Path file = temp.resolve("config.properties");
        ConfigStore store = new ConfigStore(file);
        assertFalse(Files.exists(file));
        assertEquals(AppConfig.defaults(), store.load());

        AppConfig updated = store.load().withColorMode("never");
        store.save(updated);
        assertTrue(Files.isRegularFile(file));
        assertEquals("never", new ConfigStore(file).load().colorMode());
        assertTrue(Files.readString(file).contains("NPS configuration"));

        store.reset();
        assertFalse(Files.exists(file));
        assertEquals(AppConfig.defaults(), store.load());
    }

    @Test
    void storeRejectsCorruptConfig(@TempDir Path temp) throws java.io.IOException {
        Path file = temp.resolve("config.properties");
        ConfigStore store = new ConfigStore(file);
        try {
            Files.writeString(file, "threads=zero\n");
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
        NpsException error = assertThrows(NpsException.class, store::load);
        assertTrue(error.getMessage().contains("config"));
    }

    @Test
    void platformDirectoriesAreUsable() {
        PlatformInfo platform = PlatformInfo.current();
        assertTrue(platform.dataDirectory().isAbsolute());
        assertTrue(platform.databasePath().isAbsolute());
        assertTrue(platform.databasePath().endsWith("nps.db"));
        assertTrue(platform.configPath().endsWith("config.properties"));
        assertFalse(platform.describe().isBlank());
        assertTrue(platform.platformLabel().contains("Java"));

        // The host is exactly one supported family. This must not assume macOS:
        // `isMac() == (isMac || isWindows || isLinux)` only held on macOS.
        int identified = (platform.isMac() ? 1 : 0) + (platform.isWindows() ? 1 : 0)
                + (platform.isLinux() ? 1 : 0);
        assertEquals(1, identified, platform.describe());
        String osName = platform.osName().toLowerCase(Locale.ROOT);
        assertEquals(osName.contains("mac") || osName.contains("darwin"), platform.isMac());
        assertEquals(osName.contains("win"), platform.isWindows());
        assertEquals(osName.contains("linux"), platform.isLinux());

        // Deterministic platform inputs: detection and directory selection for
        // every supported family, independent of the test host.
        Path home = Path.of("/home/test");
        PlatformInfo mac = new PlatformInfo("Mac OS X", "15.0", "aarch64", "21", "Temurin");
        assertTrue(mac.isMac());
        assertFalse(mac.isWindows());
        assertFalse(mac.isLinux());
        assertTrue(mac.isArm());
        assertTrue(slashed(PlatformInfo.dataDirectory(home, "Mac OS X", null, null, null))
                .endsWith("Library/Application Support/NPS"));
        assertTrue(mac.platformLabel().contains("macOS"));

        PlatformInfo windows = new PlatformInfo("Windows 11", "10.0", "amd64", "21", "Temurin");
        assertTrue(windows.isWindows());
        assertFalse(windows.isMac());
        assertFalse(windows.isLinux());
        assertFalse(windows.isArm());
        assertTrue(slashed(PlatformInfo.dataDirectory(home, "Windows 11", "/appdata", null, null))
                .endsWith("/appdata/NPS"));
        assertTrue(slashed(PlatformInfo.dataDirectory(home, "Windows 11", null, null, null))
                .endsWith("AppData/Roaming/NPS"));

        PlatformInfo linux = new PlatformInfo("Linux", "6.8.0", "aarch64", "21", "Temurin");
        assertTrue(linux.isLinux());
        assertFalse(linux.isMac());
        assertFalse(linux.isWindows());
        assertTrue(linux.isArm());
        assertTrue(slashed(PlatformInfo.dataDirectory(home, "Linux", null, "/xdg", null))
                .endsWith("/xdg/nps"));
        assertTrue(slashed(PlatformInfo.dataDirectory(home, "Linux", null, null, null))
                .endsWith(".local/share/nps"));
        assertTrue(slashed(PlatformInfo.dataDirectory(home, "Linux", null, null, "/opt/nps"))
                .endsWith("/opt/nps"));
        assertTrue(PlatformInfo.dataDirectory(home, "Linux", null, null, "/opt/nps").isAbsolute());
    }

    private static String slashed(Path path) {
        return path.toString().replace('\\', '/');
    }
}
