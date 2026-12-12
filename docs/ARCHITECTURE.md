# Architecture

NPS is a single-module Maven project. Everything is plain Java 21 with a small dependency
set: JLine for the interactive console, Jackson for JSON, xerial SQLite for persistence,
Pcap4J + JNA for raw packets, and SLF4J for diagnostics.

```
Main
 └── cli.NpsApplication        argument dispatch, exit codes, interrupts
      ├── cli.CliArgs          option parsing → ScanRequest/AppConfig
      ├── cli.InteractiveMenu  numbered menu over the same services
      └── cli.commands.*       scan, resume, history, compare, export, delete, config, doctor

scan pipeline
  network.TargetParser  →  models.Target      (CIDR, ranges, hostnames, IPv6)
  network.PortParser    →  List<Integer>      (lists, ranges, presets)
  discovery.DiscoveryService → DiscoveryResult (ICMP/TCP/ARP reachability)
  scanner.ScanEngine
      ├── scanner.tcp.TcpConnectScanner  (sockets + executor)
      ├── scanner.udp.UdpScanner         (datagrams, protocol payloads)
      └── scanner.raw.RawScanner         (Pcap4J SYN/ACK/FIN/NULL/XMAS)
           └── scanner.raw.TcpProbe       (explicit flags + packet construction)
  storage.ScanRepository   →  SQLite (scans, scan_targets, scan_results, findings)
  detection.ServiceDetector→  ServiceInfo (product, version, confidence)
  analysis.SecurityAnalyzer→  List<Finding>
  reporting.ReportData + reporting.export.* → txt, csv, json, xml, grepable
```

## Design choices

**One probe abstraction.** Every technique returns a `ProbeOutcome` carrying state,
confidence, evidence and round-trip time. The engine, persistence layer, filters,
detectors and exporters never branch on which scanner produced a result, so a new
technique only has to produce `ProbeOutcome`s.

**One packet builder.** `scanner.raw.TcpProbe` owns the outgoing Ethernet/IPv4/TCP
frame. `RawScanner` only supplies addresses, ports and the technique, so the exact
flag byte (including the XMAS FIN+PSH+URG set) is unit-testable without a live
capture handle.

**Detection is separated from trust.** `detection.TlsInspector` opens one inspection
connection that bypasses default trust validation so expired and self-signed
certificates can still be parsed. Certificate chain trust is a separate PKIX
validation and hostname matching is explicit; both are reported as their own fields.
Revocation is not checked and is reported as `certRevocationChecked=false`, and SAN
presence is its own field. Handshake timeouts and response sizes are bounded.

**Output is data, not HTML.** Exporters escape their own formats: CSV neutralises
spreadsheet formulas, JSON goes through Jackson, XML escapes explicitly and never
emits a DOCTYPE, and `SecureXml` disables DTD/external entities for consumers. Files
are written to a temporary file and moved into place with owner-only permissions.

**Explicit capability reporting.** `scanner.raw.RawBackendStatus` probes libpcap/Npcap,
the capture device and privileges once. If a raw technique is requested without a working
backend, `CapabilityException` fails the command with exit code 3. There is no silent
fallback to connect scanning, because a connect scan is not equivalent evidence.

**Fallback is explicit and provenanced.** `scanner.raw.RawFallback` is the only place
that may replace a raw technique. It refuses an unsupported `--fallback` value,
fails without the prerequisite when no fallback was requested, and otherwise uses
TCP connect while keeping the requested technique. `ScanRequest`, `ScanRecord`,
`ScanStats` and the txt/json/xml reports carry both values, print
`syn -> tcp-connect (fallback)` and never label connect results as raw results.

**DNS is a bounded resource.** `network.DnsResolver` owns one fixed-size pool
(`maxConcurrent` workers, `maxQueued` queue entries, abort policy) instead of a
cached thread pool. A rejected submission becomes a `ResolutionException` that
names the saturation; every future is bounded by the per-lookup timeout and
cancelled when it expires, and `close()` shuts the pool down. Both the forward and
reverse caches are bounded. Reverse DNS is opt-in (`--reverse-dns`), resolves each
target at most once and swallows failures so it can never fail a scan.

**Progress uses a monotonic clock.** `scanner.ElapsedTimer` reads `System.nanoTime()`;
wall-clock instants are still stored in scan metadata, but elapsed time and ETA never
jump when the system clock changes. `ScanEngine` contains renderer failures.

**Scan lease.** `ScanRepository.open()`/`attach()` return a `ScanLease` that owns the
result and finding buffers and the scan id. `finish()` is write-once and
`close()` records `FAILED` if no finish occurred, so a closed lease cannot
leave a scan permanently `RUNNING`; `abort()` records `FAILED`/`INTERRUPTED`. The repository holds at most one lease;
`open()` checks the lease before inserting a row, so a rejected scan creates no
RUNNING record and cannot write into the active scan. `ScanEngine` writes through
the lease; try-with-resources releases it on every exit. There is no mutable shared
"current scan" field.

**Registration lifecycle.** `ScanControl.register()` returns a `Registration`
token and shares a lock with `cancel()`/`expire()`: a resource registered after
the control is terminal is closed immediately, and the token unregisters and
closes the resource idempotently. All scanners, service detection, TLS
inspection and multicast use this lifecycle and the remaining deadline.

**Runtime budget.** `ProbeBudget.RuntimeBudget` is acquired before every network
operation, using a thread-safe saturating counter with per-category actuals.

**Streaming persistence.** `ScanEngine` emits results to a `ScanListener` as they arrive.
`cli.commands.PersistingListener` writes each result and finding inside a transaction
batch, so an interrupted scan still has every completed probe on disk. Resume replays the
stored work items and skips the ones already recorded; the unique key on
`(scan_id, address, port, protocol)` makes duplicates impossible even if a resume is
started twice. `ScanRepository.beginScan`/`endScan` refuse a second concurrent scan
in one process, and a persistence failure stops the engine and records the scan as
`FAILED` instead of losing results silently.

**Interruption is a normal outcome.** `ScanControl` carries the cancellation flag. Ctrl+C
(SIGINT) runs a shutdown hook that cancels the control, which closes every registered
socket so blocked connect and read calls unwind, then finalizes the active scan as
`INTERRUPTED` with the counters counted from the results already on disk, and exits. The
hook is short because it only drains the last buffer batch and writes one row; a second
Ctrl+C is not needed and does not force a faster exit, because the JVM runs hooks to
completion. Verified behaviour (`InterruptedAccountingTest`, `ScanCancellationTest`):
completed probes stay stored, counters are not zeroed, and a finished scan cannot be
finalized twice.

**Config is immutable.** `AppConfig` is a validated record; command-line flags derive new
instances instead of mutating shared state. `ConfigStore` reads and writes the properties
file and rejects unknown or invalid keys with a usage error rather than ignoring them.

**Filtering happens once.** `models.ResultFilter` selects results; the console renderer
and every exporter consume the filtered view, so `--open-only --service http` means the
same thing everywhere.

## Persistence schema

| Table | Contents |
| --- | --- |
| `scans` | id, timestamps, status, actual technique, requested technique, protocol, target/port specs, totals, serialised options |
| `scan_targets` | per-target resolution result, reverse name, status and discovery evidence |
| `scan_results` | one row per (scan, address, port, protocol): state, confidence, service, banner, RTT |
| `findings` | severity, rule id, description, remediation, details |
| `schema_migrations` | applied migration version, description and timestamp |

The database and its WAL/SHM sidecars are owner-only on POSIX systems. SQLite is
provided by Xerial 3.54.1.0 (SQLite 3.54.1); the schema model above is unchanged.

Schema changes are ordered migrations (`Database.MIGRATIONS`), each applied in one
transaction that also writes `schema_migrations` and `PRAGMA user_version`. A failed
migration is rolled back, a database from a newer build is refused without being
modified, and a 1.0.1 database (which recorded its version only in `schema_version`)
is detected and upgraded. Closing runs `PRAGMA wal_checkpoint(TRUNCATE)` so the file
is self-contained. The database and configuration are owner-only on POSIX platforms.

## Comparison model

`ScanRepository.compare` reads both scan records first and classifies the comparison
before diffing results: differing protocols are not comparable at all, differing
techniques only compare open/closed directly, and partial scans are flagged. Ports
present in only one scan become `newlyObserved` or `noLongerObserved` with the state
that was actually seen; they are never turned into `CLOSED`. Target coverage
differences are reported separately. `ScanComparison.identical()` requires every
list, including configuration notes and errors, to be empty. Technique
compatibility is a matrix on `ScanTechnique.comparisonMode`; state transitions
are only definitive when both sides are definitive.

## Multicast discovery

`discovery.MulticastDiscovery` is deliberately separate from
`scanner.udp.UdpScanner`. It joins real multicast groups (mDNS 224.0.0.251/ff02::fb,
SSDP 239.255.255.250), sends one query with the protocol's TTL/hop limit, validates
replies by source port and wire format, collapses duplicates and leaves the groups
afterwards. UDP port probing remains unicast and per-target. Each multicast
command has its own bounded operation budget (`discovery.MulticastBudget`): one
request per joined group, at most 4096 accepted replies, at most 8 MiB of
accepted reply bytes and one command deadline. The planned maximum and the
operations actually acquired are printed, and a dropped reply is counted.

**Lifecycle audits.** `DiscoveryService` waits for a probe in bounded slices and
re-checks the control between them, so a cancellation stops the phase promptly
even without a configured deadline. A socket closed by the lifecycle is reported
as unchecked, never as an unresponsive host. Every production network resource
is audited in `docs/RESOURCE_LIFECYCLE.md`, including raw capture handles,
executors and blocking reads.

## Bounds

`scanner.ProbeBudget` computes `targets × ports` (saturating, never overflowing) and
refuses a plan above `--max-probes` unless `--allow-large-scan` is passed. The plan is
printed before the scan starts. `ScanEngine` keeps the worker queue bounded, enforces
`--rate`, and honours cancellation. `--max-duration` sets a deadline on
`ScanControl`, which blocks new probes, closes registered sockets and prevents
further service detection; the scan is recorded as cancelled/partial. Socket
timeouts bound the unavoidable overshoot.

**Terminal output.** `cli.TerminalText` is the single renderer for remote strings;
it strips control/escape sequences and bidi controls and bounds the length before
NPS applies its own colour.

## Threading

A fixed pool of `--threads` workers pulls work items from the engine. `RateLimiter`
enforces `--rate` with a shared token bucket, and each probe uses its own socket or
packet exchange with `--timeout`. Progress is sampled on a timer rather than per probe, so
the console does not become the bottleneck on fast scans.

## Testing

`src/test/java` mirrors the package layout. Loopback fixtures in
`com.nps.support.TestServers` provide TCP, UDP, HTTP, TLS and banner servers with
ephemeral ports. Raw packet tests build and classify packets in memory, so they run
without libpcap or privileges. Every test is independent and leaves no state behind
(storage tests use temporary databases and `NPS_HOME`).
