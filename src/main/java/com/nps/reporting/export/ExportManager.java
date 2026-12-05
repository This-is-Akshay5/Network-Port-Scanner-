package com.nps.reporting.export;

import com.nps.config.PlatformInfo;
import com.nps.exceptions.NpsException;
import com.nps.reporting.ReportData;
import com.nps.models.ScanRecord;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Chooses an exporter and writes the file safely: the format must be known, the
 * parent directory must already exist, symbolic links are refused, existing
 * files require explicit overwrite, and writes are atomic.
 */
public final class ExportManager {

    private static final DateTimeFormatter FILE_STAMP =
            DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC);

    private final Map<String, Exporter> exporters = new LinkedHashMap<>();

    public ExportManager() {
        register(new TxtExporter());
        register(new CsvExporter());
        register(new JsonExporter());
        register(new XmlExporter());
        register(new GrepableExporter());
    }

    private void register(Exporter exporter) {
        exporters.put(exporter.format(), exporter);
    }

    public static List<String> formats() {
        return List.of("txt", "csv", "json", "xml", "grepable");
    }

    public Exporter exporterFor(String format) {
        String normalized = normalize(format);
        Exporter exporter = exporters.get(normalized);
        if (exporter == null) {
            throw new NpsException("unsupported report format: " + format
                    + " (available: " + String.join(", ", formats()) + ")");
        }
        return exporter;
    }

    public static String normalize(String format) {
        if (format == null || format.isBlank()) {
            throw new NpsException("report format is required (available: "
                    + String.join(", ", formats()) + ")");
        }
        String value = format.trim().toLowerCase(Locale.ROOT);
        return switch (value) {
            case "text" -> "txt";
            case "grep", "gnmap", "greppable" -> "grepable";
            default -> value;
        };
    }

    /**
     * @param outputDirectory directory for generated names; created when missing
     * @param explicitPath    user supplied path, may be null
     * @param overwrite       allow replacing an existing regular file
     */
    public Path export(ReportData data, String format, Path outputDirectory, String explicitPath,
                       boolean overwrite) {
        Exporter exporter = exporterFor(format);
        Path destination = resolveDestination(data.scan(), exporter, outputDirectory, explicitPath);
        Path parent = destination.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            throw new NpsException("output directory does not exist: " + parent);
        }
        if (Files.isSymbolicLink(destination)) {
            throw new NpsException("refusing to write through a symbolic link: " + destination);
        }
        if (Files.isDirectory(destination)) {
            throw new NpsException("output path is a directory: " + destination);
        }
        if (Files.exists(destination) && !overwrite) {
            throw new NpsException("output file already exists (use --overwrite to replace): "
                    + destination);
        }
        Path temporary = null;
        try {
            temporary = Files.createTempFile(parent, ".nps-export-", ".tmp");
            restrictPermissions(temporary);
            exporter.write(data, temporary);
            try {
                Files.move(temporary, destination, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                Files.move(temporary, destination, StandardCopyOption.REPLACE_EXISTING);
            }
            restrictPermissions(destination);
            return destination;
        } catch (IOException e) {
            throw new NpsException("cannot write report " + destination + ": " + e.getMessage(), e);
        } finally {
            if (temporary != null) {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException ignored) {
                    // Temporary file cleanup is best effort.
                }
            }
        }
    }

    /**
     * Restricts a report to the owner on POSIX file systems. Windows access
     * control lists are inherited from the per-user application directory; this
     * method is a best effort and never hides a read-only file system.
     */
    private static void restrictPermissions(Path file) {
        try {
            Files.setPosixFilePermissions(file,
                    java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // The platform (for example Windows) uses directory ACLs instead.
        }
    }

    private Path resolveDestination(ScanRecord scan, Exporter exporter, Path outputDirectory,
                                   String explicitPath) {
        if (explicitPath != null && !explicitPath.isBlank()) {
            Path raw = Path.of(explicitPath.trim());
            Path absolute = raw.isAbsolute() ? raw : Path.of("").toAbsolutePath().resolve(raw);
            Path normalized = absolute.normalize();
            if (normalized.getFileName() == null) {
                throw new NpsException("invalid output path: " + explicitPath);
            }
            return normalized;
        }
        Path directory = outputDirectory.toAbsolutePath().normalize();
        try {
            PlatformInfo.ensureDirectory(directory);
        } catch (IOException e) {
            throw new NpsException("cannot create output directory " + directory + ": "
                    + e.getMessage(), e);
        }
        String name = "nps-scan-" + scan.id() + "-" + FILE_STAMP.format(scan.startedAt())
                + "." + exporter.extension();
        return directory.resolve(name).normalize();
    }
}
