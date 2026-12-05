package com.nps.storage;

import com.nps.exceptions.StorageException;
import com.nps.models.Confidence;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ResultFilter;
import com.nps.models.ScanOptions;
import com.nps.models.ScanRequest;
import com.nps.models.ScanResult;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
import com.nps.models.ServiceInfo;
import com.nps.models.Target;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Ordered, transactional schema migrations and their safe failure modes. */
class MigrationTest {

    @TempDir
    Path temp;

    private static void exec(Path path, String... statements) throws Exception {
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + path);
             Statement statement = connection.createStatement()) {
            for (String sql : statements) {
                statement.executeUpdate(sql);
            }
        }
    }

    private static int userVersion(Path path) throws Exception {
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + path);
             Statement statement = connection.createStatement();
             var rows = statement.executeQuery("PRAGMA user_version")) {
            return rows.next() ? rows.getInt(1) : -1;
        }
    }

    private static long storeScan(Path path) throws Exception {
        try (Database database = new Database(path)) {
            database.migrate();
            ScanRepository repository = new ScanRepository(database);
            Target target = Target.of(InetAddress.getByName("127.0.0.1"));
            ScanOptions options = ScanOptions.builder().technique(ScanTechnique.TCP_CONNECT)
                    .timeoutMs(250).threads(2).rateLimit(0).build();
            ScanRequest request = new ScanRequest(List.of(target), List.of(22), options,
                    "127.0.0.1", "22");
            ScanLease lease = repository.open(request);
        long id = lease.scanId();
            lease.accept(new ScanResult(target, 22, Protocol.TCP, ScanTechnique.TCP_CONNECT,
                    PortState.OPEN, ServiceInfo.UNKNOWN, "test evidence", Instant.now(), 1,
                    Confidence.HIGH, null));
            lease.flush();
            lease.finish(ScanStatus.COMPLETED, 1, 0, 0, 0, Instant.now());
            repository.close();
            return id;
        }
    }

    private static int storedScans(Path path) throws Exception {
        try (Database database = new Database(path)) {
            ScanRepository repository = new ScanRepository(database);
            int count = repository.history(10).size();
            int results = repository.results(repository.history(10).get(0).id(),
                    ResultFilter.all()).size();
            repository.close();
            database.close();
            return count * 100 + results;
        }
    }

    @Test
    void freshDatabaseAppliesEveryMigration() throws Exception {
        Path path = temp.resolve("fresh.db");
        try (Database database = new Database(path)) {
            database.migrate();
            assertEquals(List.of(1, 2, 3), database.appliedMigrations());
            assertEquals(3, database.schemaVersion());
            assertEquals("wal", database.journalMode());
            assertTrue(database.integrityCheck().size() == 1
                    && "ok".equalsIgnoreCase(database.integrityCheck().get(0)));
        }
        assertFalse(Files.exists(Path.of(path + "-wal")),
                "closing must checkpoint the WAL into the database file");
        if (!System.getProperty("os.name", "").toLowerCase().contains("win")) {
            assertEquals("rw-------", java.nio.file.attribute.PosixFilePermissions.toString(
                    Files.getPosixFilePermissions(path)),
                    "the scan database must be readable only by its owner");
        }
    }

    @Test
    void upgradesVersionOneDatabaseWithoutLosingHistory() throws Exception {
        Path path = temp.resolve("legacy.db");
        long scanId = storeScan(path);

        exec(path,
                "DROP TABLE IF EXISTS schema_migrations",
                "DROP INDEX IF EXISTS idx_results_protocol",
                "DROP INDEX IF EXISTS idx_findings_confidence",
                "DELETE FROM schema_version",
                "INSERT INTO schema_version(version) VALUES (1)",
                "PRAGMA user_version = 0",
                // Simulate a genuine 1.x file: the later columns did not exist yet.
                "ALTER TABLE scan_targets DROP COLUMN reverse_name",
                "ALTER TABLE scans DROP COLUMN requested_technique");

        try (Database database = new Database(path)) {
            database.migrate();
            assertEquals(3, database.schemaVersion());
            assertEquals(List.of(1, 2, 3), database.appliedMigrations());
            ScanRepository repository = new ScanRepository(database);
            assertTrue(repository.scan(scanId).isPresent());
            assertEquals(1, repository.results(scanId, ResultFilter.all()).size());
            repository.close();
        }
        assertEquals(101, storedScans(path));
    }

    @Test
    void refusesANewerSchemaAndLeavesItUntouched() throws Exception {
        Path path = temp.resolve("newer.db");
        storeScan(path);
        exec(path, "PRAGMA user_version = 99");

        try (Database database = new Database(path)) {
            StorageException error = assertThrows(StorageException.class, database::migrate);
            assertTrue(error.getMessage().contains("newer"), error.getMessage());
        }
        assertEquals(99, userVersion(path));
        assertEquals(101, storedScans(path));
    }

    @Test
    void failedMigrationRollsBackAndKeepsTheOldVersion() throws Exception {
        Path path = temp.resolve("failure.db");
        storeScan(path);
        exec(path,
                "DROP TABLE IF EXISTS schema_migrations",
                "DROP INDEX IF EXISTS idx_results_protocol",
                "PRAGMA user_version = 1",
                // Simulate a genuine 1.x file: migrations 2 and 3 run again.
                "ALTER TABLE scan_targets DROP COLUMN reverse_name",
                "ALTER TABLE scans DROP COLUMN requested_technique",
                // An index and a table share a namespace, so migration 2 cannot run.
                "CREATE TABLE idx_results_protocol (conflict TEXT)");

        try (Database database = new Database(path)) {
            StorageException error = assertThrows(StorageException.class, database::migrate);
            assertTrue(error.getMessage().contains("migration 2"), error.getMessage());
        }
        assertEquals(1, userVersion(path), "a failed migration must not advance the version");

        exec(path, "DROP TABLE idx_results_protocol");
        try (Database database = new Database(path)) {
            database.migrate();
            assertEquals(3, database.schemaVersion());
        }
        assertEquals(101, storedScans(path), "scan history must survive a failed migration");
    }

    @Test
    void corruptedDatabaseFailsCleanlyWithoutTouchingTheFile() throws Exception {
        Path path = temp.resolve("corrupt.db");
        java.nio.file.Files.write(path, new byte[]{0x53, 0x51, 0x4C, 0x69, 0x74, 0x65,
                0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF});
        byte[] before = java.nio.file.Files.readAllBytes(path);
        try (Database database = new Database(path)) {
            StorageException error = assertThrows(StorageException.class, database::migrate);
            assertTrue(error.getMessage().contains("cannot"),
                    "corruption must be reported as a storage error: " + error.getMessage());
        } catch (StorageException opening) {
            assertTrue(opening.getMessage().contains("database"),
                    opening.getMessage());
        }
        assertTrue(java.util.Arrays.equals(before, java.nio.file.Files.readAllBytes(path)),
                "a corrupt database must not be modified during a failed open");
        if (System.getProperty("os.name", "").toLowerCase().contains("win")) {
            // Windows refuses to delete a file with an open handle: this is the
            // regression check for the connection leaked by a failed open.
            java.nio.file.Files.deleteIfExists(path);
            assertFalse(java.nio.file.Files.exists(path),
                    "a failed open must not keep the corrupt database locked");
        }
    }

    @Test
    void walAndShmFilesAreOwnerOnlyWhereTheyExist() throws Exception {
        Path path = temp.resolve("perms.db");
        storeScan(path);
        if (System.getProperty("os.name", "").toLowerCase().contains("win")) {
            return;
        }
        for (String suffix : new String[]{"", "-wal", "-shm"}) {
            Path file = suffix.isEmpty() ? path : Path.of(path + suffix);
            if (java.nio.file.Files.exists(file)) {
                String permissions = java.nio.file.attribute.PosixFilePermissions.toString(
                        java.nio.file.Files.getPosixFilePermissions(file));
                assertEquals("rw-------", permissions, file + " must be owner-only");
            }
        }
    }
}