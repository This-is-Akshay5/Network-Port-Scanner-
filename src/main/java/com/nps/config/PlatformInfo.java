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
        this.osName = System.getProperty("os.name", "unknown");
        this.osVersion = System.getProperty("os.version", "unknown");
        this.arch = System.getProperty("os.arch", "unknown");
        this.javaVersion = System.getProperty("java.version", "unknown");
        this.javaVendor = System.getProperty("java.vendor", "unknown");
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
        return osName.toLowerCase(Locale.ROOT).contains("win");
    }

    public boolean isMac() {
        String lower = osName.toLowerCase(Locale.ROOT);
        return lower.contains("mac") || lower.contains("darwin");
    }

    public boolean isLinux() {
        return osName.toLowerCase(Locale.ROOT).contains("linux");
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
        String override = System.getenv("NPS_HOME");
        if (override != null && !override.isBlank()) {
            return Paths.get(override).toAbsolutePath().normalize();
        }
        Path home = Paths.get(System.getProperty("user.home", ".")).toAbsolutePath().normalize();
        if (isMac()) {
            return home.resolve("Library").resolve("Application Support").resolve("NPS");
        }
        if (isWindows()) {
            String appData = System.getenv("APPDATA");
            if (appData != null && !appData.isBlank()) {
                return Paths.get(appData).toAbsolutePath().normalize().resolve("NPS");
            }
            return home.resolve("AppData").resolve("Roaming").resolve("NPS");
        }
        String xdg = System.getenv("XDG_DATA_HOME");
        if (xdg != null && !xdg.isBlank()) {
            return Paths.get(xdg).toAbsolutePath().normalize().resolve("nps");
        }
        return home.resolve(".local").resolve("share").resolve("nps");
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
