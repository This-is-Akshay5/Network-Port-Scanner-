package com.nps.storage;

import com.nps.config.PlatformInfo;
import com.nps.exceptions.StorageException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * SQLite database with ordered, transactional schema migrations.
 *
 * <p>Each migration runs inside a single transaction and records its version in
 * {@code schema_migrations} and in {@code PRAGMA user_version}. A failed
 * migration is rolled back, so a half-applied schema never becomes the recorded
 * version and scan history stays intact. A database written by a newer build is
 * refused instead of being modified. Closing checkpoints the WAL so the local
 * database file is complete on its own.
 */
public final class Database implements AutoCloseable {

    public static final int SCHEMA_VERSION = 3;

    private record Migration(int version, String description, List<String> statements) {
    }

    private static final List<String> INITIAL_SCHEMA = List.of(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                status TEXT NOT NULL,
                technique TEXT NOT NULL,
                protocol TEXT NOT NULL,
                target_spec TEXT NOT NULL,
                port_spec TEXT NOT NULL,
                total_targets INTEGER NOT NULL,
                total_ports INTEGER NOT NULL,
                options_json TEXT NOT NULL,
                open_ports INTEGER NOT NULL DEFAULT 0,
                closed_ports INTEGER NOT NULL DEFAULT 0,
                filtered_ports INTEGER NOT NULL DEFAULT 0,
                error_ports INTEGER NOT NULL DEFAULT 0
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS scan_targets (
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                original TEXT NOT NULL,
                address TEXT NOT NULL,
                family TEXT NOT NULL,
                hostname TEXT,
                status TEXT NOT NULL,
                evidence TEXT,
                PRIMARY KEY (scan_id, address)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS results (
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                target_address TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                technique TEXT NOT NULL,
                state TEXT NOT NULL,
                service TEXT,
                version TEXT,
                banner TEXT,
                details_json TEXT,
                confidence TEXT,
                evidence TEXT,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                error TEXT,
                PRIMARY KEY (scan_id, target_address, port, protocol, technique)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS findings (
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                finding_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                target_address TEXT NOT NULL,
                port INTEGER NOT NULL,
                service TEXT,
                evidence TEXT,
                explanation TEXT,
                confidence TEXT,
                remediation TEXT,
                PRIMARY KEY (scan_id, finding_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS checkpoints (
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                target_address TEXT NOT NULL,
                last_port INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (scan_id, target_address)
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_results_scan ON results(scan_id, state)",
            "CREATE INDEX IF NOT EXISTS idx_results_target ON results(scan_id, target_address, port)",
            "CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, severity)",
            "CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at DESC)",
            // Legacy version table kept so a 1.0.1 database can still be identified.
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)");

    private static final List<Migration> MIGRATIONS = List.of(
            new Migration(1, "initial scan schema", INITIAL_SCHEMA),
            new Migration(2, "protocol-aware comparison indexes", List.of(
                    "CREATE INDEX IF NOT EXISTS idx_results_protocol ON results(scan_id, protocol)",
                    "CREATE INDEX IF NOT EXISTS idx_findings_confidence"
                            + " ON findings(scan_id, confidence)")),
            new Migration(3, "reverse DNS names and requested technique provenance", List.of(
                    "ALTER TABLE scan_targets ADD COLUMN reverse_name TEXT",
                    "ALTER TABLE scans ADD COLUMN requested_technique TEXT")));

    private static final String LEDGER_SCHEMA = """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                description TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """;

    private final Path path;
    private final Connection connection;
    private volatile boolean closed;

    public Database(Path path) {
        this.path = path.toAbsolutePath().normalize();
        try {
            Path parent = this.path.getParent();
            if (parent != null) {
                PlatformInfo.ensureDirectory(parent);
            }
        } catch (IOException e) {
            throw new StorageException("cannot create database directory: " + e.getMessage(), e);
        }
        try {
            Class.forName("org.sqlite.JDBC");
        } catch (ClassNotFoundException e) {
            throw new StorageException("SQLite JDBC driver is unavailable", e);
        }
        Connection opened = null;
        try {
            opened = DriverManager.getConnection("jdbc:sqlite:" + this.path);
            opened.setAutoCommit(true);
            try (Statement statement = opened.createStatement()) {
                statement.execute("PRAGMA journal_mode=WAL");
                statement.execute("PRAGMA busy_timeout=5000");
                statement.execute("PRAGMA foreign_keys=ON");
                statement.execute("PRAGMA synchronous=NORMAL");
            }
            this.connection = opened;
            restrictToOwner(this.path);
            restrictSidecars();
        } catch (SQLException e) {
            // A failed open must not keep the SQLite file handle. On Windows an
            // open handle blocks deleting a corrupt database and its parent
            // temporary directory, so cleanup has to happen before the failure
            // is reported. Closing is best effort and keeps the original cause.
            SQLException closeFailure = closeAfterFailedOpen(opened);
            StorageException failure = new StorageException(
                    "cannot open database " + this.path + ": " + e.getMessage(), e);
            if (closeFailure != null) {
                failure.addSuppressed(closeFailure);
            }
            throw failure;
        }
    }

    /** Closes a partially opened connection, returning the close failure if any. */
    private static SQLException closeAfterFailedOpen(Connection connection) {
        if (connection == null) {
            return null;
        }
        try {
            connection.close();
            return null;
        } catch (SQLException e) {
            return e;
        }
    }

    /**
     * The database holds network inventory, so it is readable only by its owner on
     * POSIX file systems. Windows inherits the ACL of the per-user application
     * directory created with {@link PlatformInfo#ensureDirectory(Path)}.
     */
    private static void restrictToOwner(Path file) {
        try {
            java.nio.file.Files.setPosixFilePermissions(file,
                    java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        } catch (java.io.IOException | UnsupportedOperationException ignored) {
            // Non-POSIX platform or a read-only file: nothing further to enforce here.
        }
    }

    /** The WAL and SHM files contain the same network inventory, so they are
     * owner-only too where the platform supports POSIX permissions. */
    private void restrictSidecars() {
        for (String suffix : new String[]{"-wal", "-shm"}) {
            Path sidecar = path.resolveSibling(path.getFileName() + suffix);
            if (java.nio.file.Files.exists(sidecar)) {
                restrictToOwner(sidecar);
            }
        }
    }

    public Path path() {
        return path;
    }

    public Connection connection() {
        if (closed) {
            throw new StorageException("database is closed");
        }
        return connection;
    }

    /** Applies every pending migration in order; safe to call repeatedly. */
    public synchronized void migrate() {
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate(LEDGER_SCHEMA);
        } catch (SQLException e) {
            throw new StorageException("cannot create the migration ledger: " + e.getMessage(), e);
        }

        int current = userVersion();
        int legacy = 0;
        if (current == 0 && tableExists("schema_version")) {
            // A 1.0.1 database records its version in schema_version, not user_version.
            legacy = legacyVersion();
            current = legacy;
        }
        if (current > SCHEMA_VERSION) {
            throw new StorageException("database schema version " + current
                    + " is newer than this build supports (" + SCHEMA_VERSION
                    + "); upgrade NPS instead of modifying the database");
        }

        try {
            for (Migration migration : MIGRATIONS) {
                if (migration.version() > current) {
                    apply(migration);
                }
            }
            backfillLedger(Math.max(current, SCHEMA_VERSION));
            if (current < SCHEMA_VERSION) {
                setUserVersion(SCHEMA_VERSION);
            }
            if (legacy > 0) {
                setUserVersion(SCHEMA_VERSION);
            }
            List<String> integrity = quickCheck();
            if (integrity.size() != 1 || !"ok".equalsIgnoreCase(integrity.get(0))) {
                throw new StorageException("database integrity check failed after migration: "
                        + String.join("; ", integrity));
            }
        } catch (SQLException e) {
            throw new StorageException("cannot migrate database schema: " + e.getMessage(), e);
        }
    }

    private void apply(Migration migration) {
        boolean autoCommit;
        try {
            autoCommit = connection.getAutoCommit();
        } catch (SQLException e) {
            throw new StorageException("cannot read connection state: " + e.getMessage(), e);
        }
        try {
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement()) {
                for (String sql : migration.statements()) {
                    statement.executeUpdate(sql);
                }
                statement.executeUpdate("PRAGMA user_version = " + migration.version());
            }
            try (PreparedStatement insert = connection.prepareStatement(
                    "INSERT OR REPLACE INTO schema_migrations(version, description, applied_at)"
                            + " VALUES (?, ?, ?)")) {
                insert.setInt(1, migration.version());
                insert.setString(2, migration.description());
                insert.setString(3, Instant.now().toString());
                insert.executeUpdate();
            }
            connection.commit();
        } catch (SQLException e) {
            try {
                connection.rollback();
            } catch (SQLException ignored) {
                // Rollback failure is reported through the migration error below.
            }
            throw new StorageException("database migration " + migration.version() + " ("
                    + migration.description() + ") failed and was rolled back: " + e.getMessage(), e);
        } finally {
            try {
                connection.setAutoCommit(true);
            } catch (SQLException ignored) {
                // The connection is still usable for reads; the error was reported above.
            }
            if (autoCommit) {
                try {
                    connection.setAutoCommit(true);
                } catch (SQLException ignored) {
                    // Already restored above.
                }
            }
        }
    }

    private void backfillLedger(int upTo) throws SQLException {
        try (PreparedStatement insert = connection.prepareStatement(
                "INSERT OR IGNORE INTO schema_migrations(version, description, applied_at)"
                        + " VALUES (?, ?, ?)")) {
            for (Migration migration : MIGRATIONS) {
                if (migration.version() <= upTo) {
                    insert.setInt(1, migration.version());
                    insert.setString(2, migration.description());
                    insert.setString(3, Instant.now().toString());
                    insert.executeUpdate();
                }
            }
        }
    }

    private void setUserVersion(int version) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate("PRAGMA user_version = " + version);
        }
    }

    private int userVersion() {
        try (Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery("PRAGMA user_version")) {
            return result.next() ? result.getInt(1) : 0;
        } catch (SQLException e) {
            throw new StorageException("cannot read database schema version: " + e.getMessage(), e);
        }
    }

    private int legacyVersion() {
        try (Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery(
                     "SELECT version FROM schema_version LIMIT 1")) {
            return result.next() ? result.getInt(1) : 0;
        } catch (SQLException e) {
            throw new StorageException("cannot read the legacy schema version: " + e.getMessage(), e);
        }
    }

    private boolean tableExists(String table) {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?")) {
            statement.setString(1, table);
            try (ResultSet result = statement.executeQuery()) {
                return result.next();
            }
        } catch (SQLException e) {
            throw new StorageException("cannot inspect the database schema: " + e.getMessage(), e);
        }
    }

    /** The schema version recorded in the database header. */
    public synchronized int schemaVersion() {
        return userVersion();
    }

    /** The applied migration versions, oldest first. */
    public synchronized List<Integer> appliedMigrations() {
        List<Integer> versions = new ArrayList<>();
        try (Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery(
                     "SELECT version FROM schema_migrations ORDER BY version")) {
            while (result.next()) {
                versions.add(result.getInt(1));
            }
        } catch (SQLException e) {
            throw new StorageException("cannot read migrations: " + e.getMessage(), e);
        }
        return versions;
    }

    /** Runs PRAGMA integrity_check and returns the reported messages. */
    public synchronized List<String> integrityCheck() {
        return check("PRAGMA integrity_check");
    }

    private List<String> quickCheck() {
        return check("PRAGMA quick_check");
    }

    private List<String> check(String pragma) {
        List<String> messages = new ArrayList<>();
        try (Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery(pragma)) {
            while (result.next()) {
                messages.add(result.getString(1));
            }
        } catch (SQLException e) {
            throw new StorageException("integrity check failed: " + e.getMessage(), e);
        }
        return messages;
    }

    public synchronized String journalMode() {
        try (Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery("PRAGMA journal_mode")) {
            return result.next() ? result.getString(1) : "unknown";
        } catch (SQLException e) {
            return "unknown";
        }
    }

    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        try (Statement statement = connection.createStatement()) {
            // Fold the WAL into the main file so the database is self-contained.
            statement.execute("PRAGMA wal_checkpoint(TRUNCATE)");
        } catch (SQLException ignored) {
            // A read-only or already closed database still closes below.
        }
        try {
            connection.close();
        } catch (SQLException ignored) {
            // Closing is best effort; the process is exiting.
        }
        restrictToOwner(path);
    }

    static boolean exists(Path path) {
        return Files.isRegularFile(path);
    }
}