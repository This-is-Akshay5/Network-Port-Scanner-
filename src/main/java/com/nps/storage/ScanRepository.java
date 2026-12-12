package com.nps.storage;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nps.exceptions.StorageException;
import com.nps.models.AddressFamily;
import com.nps.models.Confidence;
import com.nps.models.Finding;
import com.nps.models.PortState;
import com.nps.models.Protocol;
import com.nps.models.ScanRecord;
import com.nps.models.ScanRequest;
import com.nps.models.ScanResult;
import com.nps.models.ScanStatus;
import com.nps.models.ScanTechnique;
import com.nps.models.Severity;
import com.nps.models.ServiceInfo;
import com.nps.models.Target;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * SQLite backed scan repository.
 *
 * <p>All writes are transactions with prepared statements. Results are stored
 * under a composite primary key so a repeated or resumed probe cannot create a
 * duplicate record. Every method is synchronized on a single connection, which
 * keeps SQLite writes serialized and predictable.
 */
public final class ScanRepository implements AutoCloseable {

    public static final int BATCH_SIZE = 250;

    private final Database database;
    private final ObjectMapper mapper = new ObjectMapper();

    /** At most one scan owns the shared connection and result buffers at a time. */
    private ScanLease activeLease;

    public ScanRepository(Database database) {
        this.database = database;
    }

    public Database database() {
        return database;
    }

    // ------------------------------------------------------------------
    // Scan lifecycle
    // ------------------------------------------------------------------

    /**
     * Reserves this repository for a new scan and creates its database record.
     *
     * <p>The lease is checked <em>before</em> any row is inserted, so a rejected
     * concurrent attempt leaves no RUNNING scan behind and cannot change the active
     * scan's binding. The caller must close the returned lease; every command uses
     * try-with-resources so success, cancellation and failure all release it.
     */
    public synchronized ScanLease open(ScanRequest request) {
        if (activeLease != null) {
            throw busy(activeLease.scanId(), "a new scan");
        }
        long scanId = insertScan(request);
        activeLease = new ScanLease(this, scanId);
        return activeLease;
    }

    /**
     * Acquires the lease for an existing scan (resume). No row is created and an
     * active scan is never disturbed.
     */
    public synchronized ScanLease attach(long scanId) {
        if (activeLease != null) {
            throw busy(activeLease.scanId(), "scan " + scanId);
        }
        if (scan(scanId).isEmpty()) {
            throw new StorageException("scan " + scanId + " was not found");
        }
        activeLease = new ScanLease(this, scanId);
        return activeLease;
    }

    private static StorageException busy(long running, String requested) {
        return new StorageException("another scan (id " + running + ") is already running in"
                + " this process; wait for it to finish before starting " + requested);
    }

    private long insertScan(ScanRequest request) {
        String optionsJson = encodeRequest(request);
        String sql = """
                INSERT INTO scans(started_at, status, technique, protocol, target_spec, port_spec,
                                  total_targets, total_ports, options_json, requested_technique)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (PreparedStatement statement = database.connection().prepareStatement(sql,
                Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(1, Instant.now().toString());
            statement.setString(2, ScanStatus.RUNNING.name());
            statement.setString(3, request.options().technique().id());
            statement.setString(4, request.protocol().id());
            statement.setString(5, request.targetSpec());
            statement.setString(6, request.portSpec());
            statement.setInt(7, request.targets().size());
            statement.setInt(8, request.ports().size());
            statement.setString(9, optionsJson);
            statement.setString(10, request.requestedTechnique().id());
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
                if (!keys.next()) {
                    throw new StorageException("database did not return a scan id");
                }
                return keys.getLong(1);
            }
        } catch (SQLException e) {
            throw new StorageException("cannot create scan record: " + e.getMessage(), e);
        }
    }

    synchronized void writeTarget(ScanLease lease, Target target, String status, String evidence) {
        requireActive(lease);
        String sql = """
                INSERT INTO scan_targets(scan_id, original, address, family, hostname, reverse_name,
                                         status, evidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id, address) DO UPDATE SET
                    reverse_name = excluded.reverse_name, status = excluded.status,
                    evidence = excluded.evidence
                """;
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setLong(1, lease.scanId());
            statement.setString(2, target.original());
            statement.setString(3, target.address().getHostAddress());
            statement.setString(4, target.family().name());
            statement.setString(5, target.hostname());
            statement.setString(6, target.reverseName());
            statement.setString(7, status);
            statement.setString(8, evidence);
            statement.executeUpdate();
        } catch (SQLException e) {
            throw new StorageException("cannot record scan target: " + e.getMessage(), e);
        }
    }

    /** Port-state counts of the results already stored for one scan. */
    public record StoredCounts(long open, long closed, long filtered, long errors) {

        public static final StoredCounts EMPTY = new StoredCounts(0L, 0L, 0L, 0L);
    }

    /**
     * Counts port states from persisted results. An aborted or interrupted scan
     * uses these counts instead of reporting zeroed counters for work that was
     * already durable. The mapping matches the live scan counters: ERROR is
     * counted as an error, every non-definitive state as filtered.
     */
    synchronized StoredCounts storedCounts(long scanId) {
        String sql = "SELECT state, COUNT(*) FROM results WHERE scan_id = ? GROUP BY state";
        long open = 0;
        long closed = 0;
        long filtered = 0;
        long errors = 0;
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setLong(1, scanId);
            try (ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    String raw = rows.getString(1);
                    long total = rows.getLong(2);
                    PortState state;
                    try {
                        state = PortState.valueOf(raw);
                    } catch (IllegalArgumentException | NullPointerException e) {
                        filtered += total;
                        continue;
                    }
                    switch (state) {
                        case OPEN -> open += total;
                        case CLOSED -> closed += total;
                        case ERROR -> errors += total;
                        default -> filtered += total;
                    }
                }
            }
        } catch (SQLException e) {
            throw new StorageException("cannot count stored results: " + e.getMessage(), e);
        }
        return new StoredCounts(open, closed, filtered, errors);
    }

    synchronized void writeFinish(ScanLease lease, ScanStatus status, long open, long closed,
                                  long filtered, long errors, Instant finishedAt) {
        requireActive(lease);
        String sql = """
                UPDATE scans SET status = ?, finished_at = ?, open_ports = ?, closed_ports = ?,
                                 filtered_ports = ?, error_ports = ?
                WHERE id = ?
                """;
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setString(1, status.name());
            statement.setString(2, (finishedAt == null ? Instant.now() : finishedAt).toString());
            statement.setLong(3, open);
            statement.setLong(4, closed);
            statement.setLong(5, filtered);
            statement.setLong(6, errors);
            statement.setLong(7, lease.scanId());
            statement.executeUpdate();
        } catch (SQLException e) {
            throw new StorageException("cannot finish scan record: " + e.getMessage(), e);
        }
    }

    // ------------------------------------------------------------------
    // Result sink (batched writes)
    // ------------------------------------------------------------------

    synchronized void writeResults(ScanLease lease, List<ScanResult> batch) {
        requireActive(lease);
        if (batch.isEmpty()) {
            return;
        }
        String sql = """
                INSERT INTO results(scan_id, target_address, port, protocol, technique, state,
                                    service, version, banner, details_json, confidence, evidence,
                                    timestamp, duration_ms, error)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id, target_address, port, protocol, technique) DO UPDATE SET
                    state = excluded.state, service = excluded.service,
                    version = excluded.version, banner = excluded.banner,
                    details_json = excluded.details_json, confidence = excluded.confidence,
                    evidence = excluded.evidence, timestamp = excluded.timestamp,
                    duration_ms = excluded.duration_ms, error = excluded.error
                """;
        try {
            var connection = database.connection();
            connection.setAutoCommit(false);
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                for (ScanResult result : batch) {
                    statement.setLong(1, lease.scanId());
                    statement.setString(2, result.target().address().getHostAddress());
                    statement.setInt(3, result.port());
                    statement.setString(4, result.protocol().id());
                    statement.setString(5, result.technique().id());
                    statement.setString(6, result.state().name());
                    statement.setString(7, result.service().name());
                    statement.setString(8, result.service().version());
                    statement.setString(9, result.service().banner());
                    statement.setString(10, encodeMap(result.service().details()));
                    statement.setString(11, result.confidence().name());
                    statement.setString(12, result.evidence());
                    statement.setString(13, result.timestamp().toString());
                    statement.setLong(14, result.durationMs());
                    if (result.error() == null) {
                        statement.setNull(15, Types.VARCHAR);
                    } else {
                        statement.setString(15, result.error());
                    }
                    statement.addBatch();
                }
                statement.executeBatch();
            }
            connection.commit();
            // Restore autocommit so finish(), findings and later statements commit.
            connection.setAutoCommit(true);
        } catch (SQLException e) {
            rollback();
            throw new StorageException("cannot write scan results: " + e.getMessage(), e);
        }
    }

    synchronized void writeFindings(ScanLease lease, List<Finding> batch) {
        requireActive(lease);
        if (batch.isEmpty()) {
            return;
        }
        String sql = """
                INSERT INTO findings(scan_id, finding_id, severity, title, target_address, port,
                                     service, evidence, explanation, confidence, remediation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id, finding_id) DO UPDATE SET
                    severity = excluded.severity, evidence = excluded.evidence
                """;
        try {
            var connection = database.connection();
            connection.setAutoCommit(false);
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                for (Finding finding : batch) {
                    statement.setLong(1, lease.scanId());
                    statement.setString(2, finding.id());
                    statement.setString(3, finding.severity().name());
                    statement.setString(4, finding.title());
                    statement.setString(5, finding.target().address().getHostAddress());
                    statement.setInt(6, finding.port());
                    statement.setString(7, finding.service());
                    statement.setString(8, finding.evidence());
                    statement.setString(9, finding.explanation());
                    statement.setString(10, finding.confidence().name());
                    statement.setString(11, finding.remediation());
                    statement.addBatch();
                }
                statement.executeBatch();
            }
            connection.commit();
            connection.setAutoCommit(true);
        } catch (SQLException e) {
            rollback();
            throw new StorageException("cannot write findings: " + e.getMessage(), e);
        }
    }

    /** Releases a lease; only the holder of the active lease can release it. */
    synchronized void release(ScanLease lease) {
        if (activeLease == lease) {
            activeLease = null;
        }
    }

    private void requireActive(ScanLease lease) {
        if (lease == null || activeLease != lease) {
            throw new StorageException("scan " + (lease == null ? "?" : lease.scanId())
                    + " does not own the active scan lease; its results were not written");
        }
    }

    public synchronized boolean scanActive() {
        return activeLease != null;
    }

    /** Id of the scan holding the lease, or -1 when the repository is idle. */
    public synchronized long activeScanId() {
        return activeLease == null ? -1L : activeLease.scanId();
    }

    /**
     * Finalizes an unfinished active scan as INTERRUPTED so a process shutdown
     * can never leave a scan permanently RUNNING, then releases the lease. A
     * failure to persist that final state still releases the lease.
     */
    @Override
    public synchronized void close() {
        ScanLease lease = activeLease;
        if (lease == null) {
            return;
        }
        try {
            lease.abort(new InterruptedException("scan interrupted by process shutdown"));
        } catch (RuntimeException ignored) {
            // The original interruption is not replaced by a persistence error;
            // the lease is still released below.
        } finally {
            activeLease = null;
        }
    }

    private void rollback() {
        try {
            database.connection().rollback();
            database.connection().setAutoCommit(true);
        } catch (SQLException ignored) {
            // The connection is already in a failing state.
        }
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    public synchronized List<ScanRecord> history(int limit) {
        String sql = """
                SELECT id, started_at, finished_at, status, technique, protocol, target_spec,
                       port_spec, total_targets, total_ports, open_ports, closed_ports,
                       filtered_ports, error_ports, options_json, requested_technique
                FROM scans ORDER BY id DESC LIMIT ?
                """;
        List<ScanRecord> records = new ArrayList<>();
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setInt(1, Math.max(1, Math.min(limit, 1000)));
            try (ResultSet result = statement.executeQuery()) {
                while (result.next()) {
                    records.add(readRecord(result));
                }
            }
        } catch (SQLException e) {
            throw new StorageException("cannot read scan history: " + e.getMessage(), e);
        }
        return records;
    }

    public synchronized Optional<ScanRecord> scan(long scanId) {
        String sql = """
                SELECT id, started_at, finished_at, status, technique, protocol, target_spec,
                       port_spec, total_targets, total_ports, open_ports, closed_ports,
                       filtered_ports, error_ports, options_json, requested_technique
                FROM scans WHERE id = ?
                """;
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setLong(1, scanId);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? Optional.of(readRecord(result)) : Optional.empty();
            }
        } catch (SQLException e) {
            throw new StorageException("cannot read scan " + scanId + ": " + e.getMessage(), e);
        }
    }

    private ScanRecord readRecord(ResultSet result) throws SQLException {
        String finished = result.getString("finished_at");
        return new ScanRecord(result.getLong("id"),
                Instant.parse(result.getString("started_at")),
                finished == null ? null : Instant.parse(finished),
                ScanStatus.parse(result.getString("status")),
                result.getString("technique"),
                result.getString("protocol"),
                result.getString("target_spec"),
                result.getString("port_spec"),
                result.getInt("total_targets"),
                result.getInt("total_ports"),
                result.getLong("open_ports"),
                result.getLong("closed_ports"),
                result.getLong("filtered_ports"),
                result.getLong("error_ports"),
                result.getString("options_json"),
                result.getString("requested_technique"));
    }

    public synchronized List<ScanResult> results(long scanId, com.nps.models.ResultFilter filter) {
        String sql = """
                SELECT target_address, port, protocol, technique, state, service, version, banner,
                       details_json, confidence, evidence, timestamp, duration_ms, error
                FROM results WHERE scan_id = ?
                ORDER BY target_address, port, protocol
                """;
        List<ScanResult> results = new ArrayList<>();
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setLong(1, scanId);
            try (ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    ScanResult result = readResult(rows);
                    if (filter == null || filter.matches(result)) {
                        results.add(result);
                    }
                }
            }
        } catch (SQLException e) {
            throw new StorageException("cannot read scan results: " + e.getMessage(), e);
        }
        return results;
    }

    private ScanResult readResult(ResultSet row) throws SQLException {
        String address = row.getString("target_address");
        Target target = targetOf(address);
        Protocol protocol = Protocol.parse(row.getString("protocol"));
        ScanTechnique technique = ScanTechnique.parse(row.getString("technique"));
        PortState state = PortState.parse(row.getString("state"));
        Map<String, String> details = decodeMap(row.getString("details_json"));
        ServiceInfo service = new ServiceInfo(row.getString("service"), null,
                row.getString("version"), row.getString("banner"),
                Confidence.parse(row.getString("confidence")), details);
        String timestamp = row.getString("timestamp");
        String error = row.getString("error");
        return new ScanResult(target, row.getInt("port"), protocol, technique, state, service,
                row.getString("evidence"), Instant.parse(timestamp), row.getLong("duration_ms"),
                Confidence.parse(row.getString("confidence")), error);
    }

    public synchronized List<Finding> findings(long scanId, com.nps.models.ResultFilter filter) {
        String sql = """
                SELECT finding_id, severity, title, target_address, port, service, evidence,
                       explanation, confidence, remediation
                FROM findings WHERE scan_id = ? ORDER BY severity, finding_id
                """;
        List<Finding> findings = new ArrayList<>();
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setLong(1, scanId);
            try (ResultSet row = statement.executeQuery()) {
                while (row.next()) {
                    Finding finding = new Finding(row.getString("finding_id"),
                            Severity.parse(row.getString("severity")),
                            row.getString("title"),
                            targetOf(row.getString("target_address")),
                            row.getInt("port"),
                            row.getString("service"),
                            row.getString("evidence"),
                            row.getString("explanation"),
                            Confidence.parse(row.getString("confidence")),
                            row.getString("remediation"));
                    if (filter == null || filter.matches(finding)) {
                        findings.add(finding);
                    }
                }
            }
        } catch (SQLException e) {
            throw new StorageException("cannot read findings: " + e.getMessage(), e);
        }
        return findings;
    }

    /** Ports already stored for a target, used to skip completed probes on resume. */
    public synchronized Set<Integer> completedPorts(long scanId, String address) {
        Set<Integer> ports = new LinkedHashSet<>();
        String sql = "SELECT port FROM results WHERE scan_id = ? AND target_address = ?";
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setLong(1, scanId);
            statement.setString(2, address);
            try (ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    ports.add(rows.getInt(1));
                }
            }
        } catch (SQLException e) {
            throw new StorageException("cannot read completed probes: " + e.getMessage(), e);
        }
        return ports;
    }

    public synchronized List<TargetRow> targets(long scanId) {
        String sql = """
                SELECT original, address, family, hostname, reverse_name, status, evidence
                FROM scan_targets WHERE scan_id = ? ORDER BY address
                """;
        List<TargetRow> targets = new ArrayList<>();
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setLong(1, scanId);
            try (ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    targets.add(new TargetRow(rows.getString("original"), rows.getString("address"),
                            rows.getString("family"), rows.getString("hostname"),
                            rows.getString("reverse_name"), rows.getString("status"),
                            rows.getString("evidence")));
                }
            }
        } catch (SQLException e) {
            throw new StorageException("cannot read scan targets: " + e.getMessage(), e);
        }
        return targets;
    }

    public record TargetRow(String original, String address, String family, String hostname,
                            String reverseName, String status, String evidence) {

        public TargetRow {
            reverseName = reverseName == null || reverseName.isBlank() ? null : reverseName;
        }

        /** Backward-compatible constructor without a reverse name. */
        public TargetRow(String original, String address, String family, String hostname,
                         String status, String evidence) {
            this(original, address, family, hostname, null, status, evidence);
        }

        public Target toTarget() {
            try {
                InetAddress resolved = InetAddress.getByName(address);
                return new Target(original, hostname, resolved, reverseName);
            } catch (UnknownHostException e) {
                throw new StorageException("stored target address is invalid: " + address, e);
            }
        }

        public AddressFamily addressFamily() {
            return AddressFamily.parse(family);
        }
    }

    /** Reads the persisted request options and port list. */
    @SuppressWarnings("unchecked")
    public synchronized Optional<PersistedRequest> persistedRequest(long scanId) {
        Optional<ScanRecord> record = scan(scanId);
        if (record.isEmpty()) {
            return Optional.empty();
        }
        try {
            Map<String, Object> root = mapper.readValue(record.get().optionsJson(), Map.class);
            Object options = root.get("options");
            Map<String, Object> optionMap = options instanceof Map<?, ?> map
                    ? (Map<String, Object>) map : Map.of();
            Object portsValue = root.get("ports");
            List<Integer> ports = new ArrayList<>();
            if (portsValue instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof Number number) {
                        ports.add(number.intValue());
                    }
                }
            }
            return Optional.of(new PersistedRequest(optionMap, ports, record.get()));
        } catch (IOException e) {
            throw new StorageException("stored options for scan " + scanId
                    + " are not valid JSON: " + e.getMessage(), e);
        }
    }

    public record PersistedRequest(Map<String, Object> options, List<Integer> ports,
                                    ScanRecord record) {

        public PersistedRequest {
            // Options intentionally allow null (unset interface, absent filter fields).
            options = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(options));
            ports = List.copyOf(ports);
        }
    }

    public synchronized void checkpoint(long scanId, String address, int lastPort) {
        String sql = """
                INSERT INTO checkpoints(scan_id, target_address, last_port, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(scan_id, target_address) DO UPDATE SET
                    last_port = excluded.last_port, updated_at = excluded.updated_at
                """;
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setLong(1, scanId);
            statement.setString(2, address);
            statement.setInt(3, lastPort);
            statement.setString(4, Instant.now().toString());
            statement.executeUpdate();
        } catch (SQLException e) {
            throw new StorageException("cannot write checkpoint: " + e.getMessage(), e);
        }
    }

    public synchronized boolean delete(long scanId) {
        try (PreparedStatement statement = database.connection().prepareStatement(
                "DELETE FROM scans WHERE id = ?")) {
            statement.setLong(1, scanId);
            return statement.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new StorageException("cannot delete scan " + scanId + ": " + e.getMessage(), e);
        }
    }

    /**
     * Coverage-aware comparison of two stored scans.
     *
     * <p>A port present in only one scan is never treated as CLOSED. It is
     * reported as newly observed or no longer observed with the state that was
     * actually seen. Different protocols and scan techniques are reported as not
     * comparable instead of being silently diffed, and a partial scan (interrupted,
     * cancelled or failed) is flagged as such.
     */
    public synchronized ScanComparison compare(long firstId, long secondId) {
        ScanRecord firstRecord = scan(firstId).orElseThrow(() ->
                new StorageException("scan " + firstId + " was not found"));
        ScanRecord secondRecord = scan(secondId).orElseThrow(() ->
                new StorageException("scan " + secondId + " was not found"));

        List<String> newlyOpen = new ArrayList<>();
        List<String> noLongerOpen = new ArrayList<>();
        List<String> stateChanges = new ArrayList<>();
        List<String> newlyObserved = new ArrayList<>();
        List<String> noLongerObserved = new ArrayList<>();
        List<String> notComparable = new ArrayList<>();
        List<String> configurationNotes = new ArrayList<>();
        List<String> errors = new ArrayList<>();

        if (!firstRecord.protocol().equals(secondRecord.protocol())) {
            errors.add("scan #" + firstId + " is " + firstRecord.protocol() + " and scan #" + secondId
                    + " is " + secondRecord.protocol()
                    + "; their port states are not comparable");
            return new ScanComparison(firstId, secondId, newlyOpen, noLongerOpen, stateChanges,
                    newlyObserved, noLongerObserved, notComparable, configurationNotes, errors);
        }
        boolean sameTechnique = firstRecord.technique().equals(secondRecord.technique());
        ScanTechnique firstTechnique = ScanTechnique.parse(firstRecord.technique());
        ScanTechnique secondTechnique = ScanTechnique.parse(secondRecord.technique());
        ScanTechnique.ComparisonMode mode =
                firstTechnique.comparisonMode(secondTechnique);
        if (mode == ScanTechnique.ComparisonMode.NONE) {
            errors.add("scan #" + firstId + " used " + firstRecord.technique() + " and scan #" + secondId
                    + " used " + secondRecord.technique()
                    + "; these techniques do not produce interchangeable OPEN/CLOSED evidence,"
                    + " so their port states are not compared");
        } else if (!sameTechnique) {
            configurationNotes.add("scan #" + firstId + " used " + firstRecord.technique()
                    + " and scan #" + secondId + " used " + secondRecord.technique()
                    + "; both prove open/closed with a completed handshake, so definitive states"
                    + " are compared directly");
        }
        if (firstRecord.status() != ScanStatus.COMPLETED) {
            errors.add("scan #" + firstId + " is " + firstRecord.status().label()
                    + "; its missing ports are no longer observed, not closed");
        }
        if (secondRecord.status() != ScanStatus.COMPLETED) {
            errors.add("scan #" + secondId + " is " + secondRecord.status().label()
                    + "; its missing ports are newly observed, not closed");
        }

        Set<String> firstTargets = targetAddresses(firstId);
        Set<String> secondTargets = targetAddresses(secondId);
        if (!firstTargets.isEmpty() || !secondTargets.isEmpty()) {
            Set<String> onlyFirst = new TreeSet<>(firstTargets);
            onlyFirst.removeAll(secondTargets);
            Set<String> onlySecond = new TreeSet<>(secondTargets);
            onlySecond.removeAll(firstTargets);
            if (!onlyFirst.isEmpty()) {
                errors.add("scan #" + secondId + " did not scan " + onlyFirst.size()
                        + " target(s) that scan #" + firstId + " scanned, for example "
                        + first(onlyFirst) + "; those targets are no longer observed, not closed");
            }
            if (!onlySecond.isEmpty()) {
                errors.add("scan #" + firstId + " did not scan " + onlySecond.size()
                        + " target(s) that scan #" + secondId + " scanned, for example "
                        + first(onlySecond) + "; those targets are newly observed, not closed");
            }
        }

        noteConfigurationDifferences(firstId, secondId, firstRecord, secondRecord, configurationNotes);
        Map<String, String> first = stateMap(firstId);
        Map<String, String> second = stateMap(secondId);

        Set<String> keys = new TreeSet<>(first.keySet());
        keys.addAll(second.keySet());
        for (String key : keys) {
            String before = first.get(key);
            String after = second.get(key);
            if (before == null) {
                newlyObserved.add(key + " " + after
                        + " (not examined by scan #" + firstId + "; not a state change)");
                continue;
            }
            if (after == null) {
                noLongerObserved.add(key + " " + before
                        + " (not examined by scan #" + secondId + "; not treated as closed)");
                continue;
            }
            if (mode == ScanTechnique.ComparisonMode.NONE) {
                notComparable.add(key + " " + before + " -> " + after
                        + " (observed with techniques that are not interchangeable;"
                        + (before.equals(after)
                        ? " an equal state does not establish identical scans)"
                        : " this is not a definitive state change)"));
                continue;
            }
            PortState previously = PortState.parse(before);
            PortState now = PortState.parse(after);
            if (before.equals(after)) {
                if (!sameTechnique && !previously.definitive()) {
                    notComparable.add(key + " " + before + " -> " + after
                            + " (equal uncertain state observed by different techniques;"
                            + " this does not establish identical scans)");
                }
                continue;
            }
            if (!previously.definitive() || !now.definitive()) {
                notComparable.add(key + " " + before + " -> " + after
                        + " (at least one state is inconclusive; this is not a definitive"
                        + " state change)");
            } else if (now == PortState.OPEN) {
                newlyOpen.add(key + " " + before + " -> " + after);
            } else if (previously == PortState.OPEN) {
                noLongerOpen.add(key + " " + before + " -> " + after);
            } else {
                stateChanges.add(key + " " + before + " -> " + after);
            }
        }
        return new ScanComparison(firstId, secondId, newlyOpen, noLongerOpen, stateChanges,
                newlyObserved, noLongerObserved, notComparable, configurationNotes, errors);
    }

    private void noteConfigurationDifferences(long firstId, long secondId, ScanRecord firstRecord,
                                              ScanRecord secondRecord, List<String> notes) {
        Map<String, Object> firstOptions;
        Map<String, Object> secondOptions;
        try {
            firstOptions = persistedRequest(firstId).map(PersistedRequest::options).orElse(Map.of());
            secondOptions = persistedRequest(secondId).map(PersistedRequest::options).orElse(Map.of());
        } catch (StorageException e) {
            notes.add("stored scan options could not be read (" + e.getMessage()
                    + "); only port coverage was compared");
            return;
        }
        String[][] scalarKeys = {
                {"addressFamily", "address family"},
                {"discovery", "host discovery"},
                {"timeoutMs", "connect timeout (ms)"},
                {"readTimeoutMs", "read timeout (ms)"},
                {"retries", "retries"},
                {"interface", "interface"}
        };
        for (String[] key : scalarKeys) {
            Object before = firstOptions.get(key[0]);
            Object after = secondOptions.get(key[0]);
            if (before != null && after != null && !before.equals(after)) {
                notes.add("scan #" + firstId + " used " + key[1] + " " + before + " and scan #"
                        + secondId + " used " + key[1] + " " + after
                        + "; port states stay comparable but the observation conditions differ");
            }
        }
        for (String key : new String[]{"serviceDetection", "bannerGrab"}) {
            Object before = firstOptions.get(key);
            Object after = secondOptions.get(key);
            if (before != null && after != null && !before.equals(after)) {
                notes.add("scan #" + firstId + " and scan #" + secondId + " differ in " + key
                        + " (" + before + " vs " + after + "); port states remain comparable,"
                        + " but stored service details may not");
            }
        }
        if (firstRecord.totalPorts() != secondRecord.totalPorts()) {
            notes.add("scan #" + firstId + " declared " + firstRecord.totalPorts()
                    + " port(s) and scan #" + secondId + " declared "
                    + secondRecord.totalPorts() + "; results missing from a scan are"
                    + " newly/no longer observed, never closed");
        }
        if (firstRecord.totalTargets() != secondRecord.totalTargets()) {
            notes.add("scan #" + firstId + " declared " + firstRecord.totalTargets()
                    + " target(s) and scan #" + secondId + " declared "
                    + secondRecord.totalTargets());
        }
    }

    private static String first(Set<String> values) {
        for (String value : values) {
            return value;
        }
        return "";
    }

    private Set<String> targetAddresses(long scanId) {
        Set<String> addresses = new TreeSet<>();
        for (TargetRow row : targets(scanId)) {
            addresses.add(row.address());
        }
        return addresses;
    }

    private Map<String, String> stateMap(long scanId) {
        Map<String, String> states = new LinkedHashMap<>();
        String sql = """
                SELECT target_address, port, protocol, state FROM results WHERE scan_id = ?
                ORDER BY target_address, port, protocol
                """;
        try (PreparedStatement statement = database.connection().prepareStatement(sql)) {
            statement.setLong(1, scanId);
            try (ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    states.put(rows.getString("target_address") + ":" + rows.getInt("port")
                            + "/" + rows.getString("protocol"), rows.getString("state"));
                }
            }
        } catch (SQLException e) {
            throw new StorageException("cannot compare scans: " + e.getMessage(), e);
        }
        return states;
    }

    public synchronized boolean integrityCheck() {
        List<String> messages = database.integrityCheck();
        return messages.size() == 1 && "ok".equalsIgnoreCase(messages.get(0));
    }

    public synchronized int count(long scanId) {
        try (PreparedStatement statement = database.connection().prepareStatement(
                "SELECT COUNT(*) FROM results WHERE scan_id = ?")) {
            statement.setLong(1, scanId);
            try (ResultSet rows = statement.executeQuery()) {
                return rows.next() ? rows.getInt(1) : 0;
            }
        } catch (SQLException e) {
            throw new StorageException("cannot count results: " + e.getMessage(), e);
        }
    }

    private Target targetOf(String address) {
        try {
            return new Target(address, null, InetAddress.getByName(address));
        } catch (UnknownHostException e) {
            throw new StorageException("invalid stored address: " + address, e);
        }
    }

    private String encodeRequest(ScanRequest request) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("options", request.options().toMap());
        root.put("ports", request.ports());
        try {
            return mapper.writeValueAsString(root);
        } catch (JsonProcessingException e) {
            throw new StorageException("cannot serialize scan options: " + e.getMessage(), e);
        }
    }

    private String encodeMap(Map<String, String> details) {
        try {
            return mapper.writeValueAsString(details);
        } catch (JsonProcessingException e) {
            throw new StorageException("cannot serialize service details: " + e.getMessage(), e);
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> decodeMap(String json) {
        if (json == null || json.isBlank()) {
            return Map.of();
        }
        try {
            Map<String, Object> raw = mapper.readValue(json, Map.class);
            Map<String, String> details = new LinkedHashMap<>();
            raw.forEach((key, value) -> details.put(key, value == null ? "" : value.toString()));
            return details;
        } catch (IOException e) {
            return Map.of();
        }
    }
}
