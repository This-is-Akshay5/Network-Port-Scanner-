package com.nps.config;

import com.nps.exceptions.NpsException;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Properties;

/**
 * Loads and saves {@code config.properties} in the platform data directory.
 * Writes are atomic (temporary file + move) so an interrupted write cannot
 * corrupt the configuration.
 */
public final class ConfigStore {

    private final Path path;
    private final AppConfig defaults;
    private AppConfig cached;

    public ConfigStore(Path path) {
        this(path, AppConfig.defaults());
    }

    public ConfigStore(Path path, AppConfig defaults) {
        this.path = path;
        this.defaults = defaults;
    }

    public Path path() {
        return path;
    }

    public AppConfig defaults() {
        return defaults;
    }

    public synchronized AppConfig load() {
        if (cached != null) {
            return cached;
        }
        if (!Files.exists(path)) {
            cached = defaults;
            return cached;
        }
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(path)) {
            properties.load(in);
        } catch (IOException e) {
            throw new NpsException("cannot read configuration file " + path + ": " + e.getMessage(), e);
        }
        try {
            cached = AppConfig.fromProperties(properties, defaults);
        } catch (IllegalArgumentException e) {
            throw new NpsException("invalid configuration in " + path + ": " + e.getMessage());
        }
        return cached;
    }

    public synchronized void save(AppConfig config) {
        try {
            PlatformInfo.ensureDirectory(path.getParent());
            if (Files.isSymbolicLink(path)) {
                throw new NpsException("refusing to write configuration through a symbolic link: "
                        + path);
            }
            Path temp = path.resolveSibling(path.getFileName() + ".tmp");
            Properties properties = config.toProperties();
            try (OutputStream out = Files.newOutputStream(temp)) {
                properties.store(out, "NPS configuration");
            }
            restrictToOwner(temp);
            Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            restrictToOwner(path);
            cached = config;
        } catch (IOException e) {
            throw new NpsException("cannot write configuration file " + path + ": " + e.getMessage(), e);
        }
    }

    /** The configuration records local paths and defaults, so keep it owner-only. */
    private static void restrictToOwner(Path file) {
        try {
            Files.setPosixFilePermissions(file,
                    java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        } catch (IOException | UnsupportedOperationException ignored) {
            // Windows uses the ACL of the per-user application directory instead.
        }
    }

    public synchronized void reset() {
        try {
            Files.deleteIfExists(path);
        } catch (IOException e) {
            throw new NpsException("cannot reset configuration file " + path + ": " + e.getMessage(), e);
        }
        cached = defaults;
    }
}
