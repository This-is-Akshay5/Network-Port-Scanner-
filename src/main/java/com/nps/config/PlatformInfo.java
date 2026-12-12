package com.nps.config;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;

/**
 * Platform detection and per-user application directories. No machine specific
 * path is ever hardcoded into scan data or reports.
 */
public final class PlatformInfo {

    private final String osName;
    private final String osVersion;
    private final String arch;
    private final String javaVersion;
    private final String javaVendor;

    public PlatformInfo() {
        this(System.getProperty("os.name", "unknown"),
                System.getProperty("os.version", "unknown"),
                System.getProperty("os.arch", "unknown"),
                System.getProperty("java.version", "unknown"),
                System.getProperty("java.vendor", "unknown"));
    }

    /** Visible for tests: detects an explicit platform instead of the host. */
    PlatformInfo(String osName, String osVersion, String arch, String javaVersion,
                 String javaVendor) {
        this.osName = osName == null || osName.isBlank() ? "unknown" : osName;
        this.osVersion = osVersion == null ? "unknown" : osVersion;
        this.arch = arch == null || arch.isBlank() ? "unknown" : arch;
        this.javaVersion = javaVersion == null ? "unknown" : javaVersion;
        this.javaVendor = javaVendor == null ? "unknown" : javaVendor;
    }

    public static PlatformInfo current() {
        return new PlatformInfo();
    }

    public String osName() {
        return osName;
    }

    public String osVersion() {
        return osVersion;
    }

    public String arch() {
        return arch;
    }

    public String javaVersion() {
        return javaVersion;
    }

    public String javaVendor() {
        return javaVendor;
    }

    public boolean isWindows() {
        return isWindowsOs(osName);
    }

    public boolean isMac() {
        return isMacOs(osName);
    }

    public boolean isLinux() {
        return isLinuxOs(osName);
    }

    private static boolean isWindowsOs(String name) {
        // "Darwin" contains the letters "win", so a substring test would classify
        // macOS as Windows. Windows system properties start with "Windows".
        String lower = name.toLowerCase(Locale.ROOT).trim();
        return lower.startsWith("windows") || lower.startsWith("win32")
                || lower.startsWith("winnt");
    }

    private static boolean isMacOs(String name) {
        String lower = name.toLowerCase(Locale.ROOT).trim();
        return lower.startsWith("mac") || lower.contains("darwin")
                || lower.contains("mac os") || lower.contains("macos");
    }

    private static boolean isLinuxOs(String name) {
        return name.toLowerCase(Locale.ROOT).contains("linux");
    }

    public boolean isArm() {
        String lower = arch.toLowerCase(Locale.ROOT);
        return lower.contains("aarch64") || lower.contains("arm64") || lower.contains("arm");
    }

    public String platformLabel() {
        String os = isMac() ? "macOS" : isWindows() ? "Windows" : isLinux() ? "Linux" : osName;
        return os + " " + arch + " / Java " + javaVersion;
    }

    /**
     * Root application data directory. Overridable with the NPS_HOME environment
     * variable, which keeps tests and portable installs away from the user profile.
     */
    public Path dataDirectory() {
        return dataDirectory(Paths.get(System.getProperty("user.home", ".")), osName,
                System.getenv("APPDATA"), System.getenv("XDG_DATA_HOME"),
                System.getenv("NPS_HOME"));
    }

    /**
     * Visible for tests: the data directory from explicit home and environment
     * values, so directory selection can be verified deterministically for
     * macOS, Windows and Linux on any host.
     */
    static Path dataDirectory(Path home, String osName, String appData, String xdgDataHome,
                              String npsHome) {
        if (npsHome != null && !npsHome.isBlank()) {
            return Paths.get(npsHome).toAbsolutePath().normalize();
        }
        Path base = home.toAbsolutePath().normalize();
        if (isMacOs(osName)) {
            return base.resolve("Library").resolve("Application Support").resolve("NPS");
        }
        if (isWindowsOs(osName)) {
            if (appData != null && !appData.isBlank()) {
                return Paths.get(appData).toAbsolutePath().normalize().resolve("NPS");
            }
            return base.resolve("AppData").resolve("Roaming").resolve("NPS");
        }
        if (xdgDataHome != null && !xdgDataHome.isBlank()) {
            return Paths.get(xdgDataHome).toAbsolutePath().normalize().resolve("nps");
        }
        return base.resolve(".local").resolve("share").resolve("nps");
    }

    public Path databasePath() {
        return dataDirectory().resolve("nps.db");
    }

    public Path configPath() {
        return dataDirectory().resolve("config.properties");
    }

    public Path defaultOutputDirectory() {
        return Paths.get(System.getProperty("user.home", ".")).toAbsolutePath().normalize()
                .resolve("nps-reports");
    }

    /** Create a directory with owner-only permissions where the platform supports it. */
    public static Path ensureDirectory(Path directory) throws IOException {
        if (!Files.exists(directory)) {
            Files.createDirectories(directory);
        }
        if (!Files.isDirectory(directory)) {
            throw new IOException("not a directory: " + directory);
        }
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
            try {
                Set<PosixFilePermission> permissions = EnumSet.of(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE,
                        PosixFilePermission.OWNER_EXECUTE);
                Files.setPosixFilePermissions(directory, permissions);
            } catch (UnsupportedOperationException | IOException ignored) {
                // Best effort: the directory is still usable.
            }
        }
        return directory;
    }

    public String describe() {
        return "OS: " + osName + " " + osVersion + System.lineSeparator()
                + "Architecture: " + arch + (isArm() ? " (arm)" : "") + System.lineSeparator()
                + "Java: " + javaVersion + " (" + javaVendor + ")" + System.lineSeparator()
                + "Processors: " + Runtime.getRuntime().availableProcessors() + System.lineSeparator()
                + "Data directory: " + dataDirectory();
    }
}
