package com.nps.storage;

import com.nps.models.DiscoveryMode;
import com.nps.models.ScanOptions;
import com.nps.models.ScanRecord;
import com.nps.models.ScanRequest;
import com.nps.models.ScanTechnique;
import com.nps.models.Target;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Fallback provenance and reverse names must survive the database round-trip. */
class ProvenanceStorageTest {

    @TempDir
    Path temp;

    private static Target target() throws Exception {
        return new Target("192.0.2.70", null, InetAddress.getByName("192.0.2.70"),
                "ptr.example.test");
    }

    @Test
    void requestedAndActualTechniquesAreStoredSeparately() throws Exception {
        try (Database database = new Database(temp.resolve("nps.db"))) {
            database.migrate();
            ScanRepository repository = new ScanRepository(database);
            ScanOptions options = ScanOptions.builder().technique(ScanTechnique.TCP_CONNECT)
                    .discovery(DiscoveryMode.NONE).build();
            ScanRequest request = new ScanRequest(List.of(target()), List.of(22), options,
                    "192.0.2.70", "22", ScanTechnique.TCP_SYN);
            try (ScanLease lease = repository.open(request)) {
                long scanId = lease.scanId();
                lease.recordTarget(target(), "scanned", "discovery disabled");
                lease.finish(com.nps.models.ScanStatus.COMPLETED, 0, 0, 0, 0,
                        java.time.Instant.now());
                ScanRecord record = repository.scan(scanId).orElseThrow();
                assertEquals("tcp-connect", record.technique());
                assertEquals("syn", record.requestedTechnique());
                assertTrue(record.fallbackApplied());
                assertEquals("syn -> tcp-connect (fallback)", record.techniqueText());

                ScanRecord fromHistory = repository.history(10).get(0);
                assertEquals("syn", fromHistory.requestedTechnique(),
                        "history must read the stored requested technique");

                ScanRepository.TargetRow row = repository.targets(scanId).get(0);
                assertEquals("ptr.example.test", row.reverseName());
                assertEquals("ptr.example.test", row.toTarget().reverseText());
                assertEquals("192.0.2.70", row.toTarget().cleanAddressText());

                ScanRepository.PersistedRequest persisted =
                        repository.persistedRequest(scanId).orElseThrow();
                assertEquals(ScanTechnique.TCP_CONNECT,
                        ScanOptions.fromMap(persisted.options()).technique(),
                        "resume must keep scanning with the technique that actually ran");
            }
        }
    }
}
