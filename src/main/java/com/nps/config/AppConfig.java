package com.nps.config;

import com.nps.models.DiscoveryMode;
import com.nps.models.IpPreference;
import com.nps.models.ScanOptions;
import com.nps.models.ScanTechnique;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import java.util.Properties;

/**
 * Validated application configuration. Values are immutable once loaded; command
 * line flags produce a new instance rather than mutating shared state.
 */
public record AppConfig(int timeoutMs, int readTimeoutMs, int threads, int retries, int rate,
                        String defaultPorts, String defaultScanType, DiscoveryMode discovery,
                        IpPreference family, int maxTargets, Path outputDirectory, Path databasePath,
                        String colorMode, String logLevel, String interfaceName, int dnsTimeoutMs,
                        long maxProbes) {

    public static final String DEFAULT_PORT_SPEC = "common";

    public AppConfig {
        if (timeoutMs < 50 || timeoutMs > 600_000) {
            throw new IllegalArgumentException("timeout must be between 50 and 600000 ms");
        }
        if (readTimeoutMs < 50 || readTimeoutMs > 600_000) {
            throw new IllegalArgumentException("read-timeout must be between 50 and 600000 ms");
        }
        if (threads < 1 || threads > ScanOptions.MAX_THREADS) {
            throw new IllegalArgumentException("threads must be between 1 and " + ScanOptions.MAX_THREADS);
        }
        if (retries < 0 || retries > 10) {
            throw new IllegalArgumentException("retries must be between 0 and 10");
        }
        if (rate < 0) {
            throw new IllegalArgumentException("rate must be 0 (unlimited) or positive");
        }
        if (maxTargets < 1 || maxTargets > 1_000_000) {
            throw new IllegalArgumentException("max-targets must be between 1 and 1000000");
        }
        if (dnsTimeoutMs < 100 || dnsTimeoutMs > 120_000) {
            throw new IllegalArgumentException("dns-timeout must be between 100 and 120000 ms");
        }
        if (maxProbes < 1 || maxProbes > 1_000_000_000L) {
            throw new IllegalArgumentException("max-probes must be between 1 and 1000000000");
        }
        if (defaultPorts == null || defaultPorts.isBlank()) {
            defaultPorts = DEFAULT_PORT_SPEC;
        }
        ScanTechnique.parse(defaultScanType);
        String mode = colorMode == null ? "auto" : colorMode.trim().toLowerCase(Locale.ROOT);
        if (!mode.equals("auto") && !mode.equals("always") && !mode.equals("never")) {
            throw new IllegalArgumentException("color must be auto, always or never");
        }
        colorMode = mode;
        String level = logLevel == null ? "warn" : logLevel.trim().toLowerCase(Locale.ROOT);
        if (!level.equals("error") && !level.equals("warn") && !level.equals("info")
                && !level.equals("debug") && !level.equals("off")) {
            throw new IllegalArgumentException("log level must be error, warn, info, debug or off");
        }
        logLevel = level;
        interfaceName = interfaceName == null || interfaceName.isBlank() ? null : interfaceName.trim();
    }

    public static AppConfig defaults() {
        PlatformInfo platform = PlatformInfo.current();
        return new AppConfig(ScanOptions.DEFAULT_TIMEOUT_MS, ScanOptions.DEFAULT_READ_TIMEOUT_MS,
                ScanOptions.DEFAULT_THREADS, ScanOptions.DEFAULT_RETRIES, ScanOptions.DEFAULT_RATE,
                DEFAULT_PORT_SPEC, ScanTechnique.TCP_CONNECT.id(), DiscoveryMode.PING,
                IpPreference.AUTO, ScanOptions.DEFAULT_MAX_TARGETS,
                platform.defaultOutputDirectory(), platform.databasePath(), "auto", "warn",
                null, 5000, com.nps.scanner.ProbeBudget.DEFAULT_MAX_PROBES);
    }

    public AppConfig withDatabasePath(Path path) {
        return new AppConfig(timeoutMs, readTimeoutMs, threads, retries, rate, defaultPorts,
                defaultScanType, discovery, family, maxTargets, outputDirectory, path, colorMode,
                logLevel, interfaceName, dnsTimeoutMs, maxProbes);
    }

    public AppConfig withOutputDirectory(Path path) {
        return new AppConfig(timeoutMs, readTimeoutMs, threads, retries, rate, defaultPorts,
                defaultScanType, discovery, family, maxTargets, path, databasePath, colorMode,
                logLevel, interfaceName, dnsTimeoutMs, maxProbes);
    }

    public AppConfig withInterface(String name) {
        return new AppConfig(timeoutMs, readTimeoutMs, threads, retries, rate, defaultPorts,
                defaultScanType, discovery, family, maxTargets, outputDirectory, databasePath,
                colorMode, logLevel, name, dnsTimeoutMs, maxProbes);
    }

    public AppConfig withColorMode(String mode) {
        return new AppConfig(timeoutMs, readTimeoutMs, threads, retries, rate, defaultPorts,
                defaultScanType, discovery, family, maxTargets, outputDirectory, databasePath,
                mode, logLevel, interfaceName, dnsTimeoutMs, maxProbes);
    }

    public AppConfig withLogLevel(String level) {
        return new AppConfig(timeoutMs, readTimeoutMs, threads, retries, rate, defaultPorts,
                defaultScanType, discovery, family, maxTargets, outputDirectory, databasePath,
                colorMode, level, interfaceName, dnsTimeoutMs, maxProbes);
    }

    public Properties toProperties() {
        Properties properties = new Properties();
        properties.setProperty("timeout", Integer.toString(timeoutMs));
        properties.setProperty("read-timeout", Integer.toString(readTimeoutMs));
        properties.setProperty("threads", Integer.toString(threads));
        properties.setProperty("retries", Integer.toString(retries));
        properties.setProperty("rate", Integer.toString(rate));
        properties.setProperty("default-ports", defaultPorts);
        properties.setProperty("default-scan-type", defaultScanType);
        properties.setProperty("discovery", discovery.id());
        properties.setProperty("address-family", family.id());
        properties.setProperty("max-targets", Integer.toString(maxTargets));
        properties.setProperty("output-dir", outputDirectory.toString());
        properties.setProperty("database", databasePath.toString());
        properties.setProperty("color", colorMode);
        properties.setProperty("log-level", logLevel);
        properties.setProperty("interface", interfaceName == null ? "" : interfaceName);
        properties.setProperty("dns-timeout", Integer.toString(dnsTimeoutMs));
        properties.setProperty("max-probes", Long.toString(maxProbes));
        return properties;
    }

    public static AppConfig fromProperties(Properties properties, AppConfig fallback) {
        AppConfig base = fallback == null ? defaults() : fallback;
        return new AppConfig(
                intValue(properties, "timeout", base.timeoutMs),
                intValue(properties, "read-timeout", base.readTimeoutMs),
                intValue(properties, "threads", base.threads),
                intValue(properties, "retries", base.retries),
                intValue(properties, "rate", base.rate),
                properties.getProperty("default-ports", base.defaultPorts),
                properties.getProperty("default-scan-type", base.defaultScanType),
                parseDiscovery(properties.getProperty("discovery"), base.discovery),
                parseFamily(properties.getProperty("address-family"), base.family),
                intValue(properties, "max-targets", base.maxTargets),
                pathValue(properties, "output-dir", base.outputDirectory),
                pathValue(properties, "database", base.databasePath),
                properties.getProperty("color", base.colorMode),
                properties.getProperty("log-level", base.logLevel),
                properties.getProperty("interface", base.interfaceName),
                intValue(properties, "dns-timeout", base.dnsTimeoutMs),
                longValue(properties, "max-probes", base.maxProbes));
    }

    private static int intValue(Properties properties, String key, int fallback) {
        String raw = properties.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("configuration key '" + key
                    + "' must be an integer, got: " + raw);
        }
    }

    private static long longValue(Properties properties, String key, long fallback) {
        String raw = properties.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("configuration key '" + key
                    + "' must be an integer, got: " + raw);
        }
    }

    private static Path pathValue(Properties properties, String key, Path fallback) {
        String raw = properties.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        return Paths.get(raw.trim()).toAbsolutePath().normalize();
    }

    private static DiscoveryMode parseDiscovery(String raw, DiscoveryMode fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        return DiscoveryMode.parse(raw);
    }

    private static IpPreference parseFamily(String raw, IpPreference fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "auto" -> IpPreference.AUTO;
            case "ipv4", "4" -> IpPreference.IPV4;
            case "ipv6", "6" -> IpPreference.IPV6;
            default -> throw new IllegalArgumentException("address-family must be auto, ipv4 or ipv6");
        };
    }
}
