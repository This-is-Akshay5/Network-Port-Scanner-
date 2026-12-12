## Unreleased — reliability, correctness and security remediation (2026-12-12)

No CLI command, report format or stored scan was removed; existing databases still
open and migrate in place. Version stays 1.0.6.

### Fixed

- **The default-gateway lookup could stall on a full output pipe.** `DefaultRoute.run`
  waited for the system command to exit before it read the merged output, so a command
  that wrote more than the pipe buffer blocked on its own write and the lookup always
  timed out. Output is now drained on a separate thread while the caller waits, still
  bounded to 64 KiB and still discarded and reaped on timeout or interruption
  (`NetworkPlatformHelpersTest.largeChildOutputIsDrainedWhileTheChildRuns`).
- **Packaging permissions were not verified.** The release verifier now fails when
  `bin/nps` or any `scripts/*.sh` is not executable after extraction, so a ZIP built on
  a platform that drops the mode cannot ship silently.
- **Discovery lost responsive hosts behind a slow target.** Results were collected in
  submission order, so a slow early target blocked collection and later targets that
  had already answered were marked unchecked when the deadline expired. Results are now
  consumed in completion order (`ExecutorCompletionService`), assembled back in target
  order for deterministic output, and a completed probe keeps its result even when it
  consumed the last operation of the discovery budget (`DiscoveryCompletionOrderTest`).
- **Service identity came from the port number.** FTP, SMTP, POP3, IMAP and Telnet are
  now identified only from valid protocol greetings (FTP 220, SMTP 220 plus a 250 EHLO
  answer, POP3 `+OK`, IMAP `* OK`/`* PREAUTH`, Telnet IAC negotiation or a login
  prompt); a valid HTTP response on port 21 or 23 is reported as HTTP. An unrecognised
  greeting stays UNKNOWN at LOW confidence.
- **PostgreSQL accepted one byte as proof, and Redis accepted any `-ERR`.** A single
  `S`/`N` answer is now LOW confidence: `S` must be followed by a TLS record and `N` by
  a protocol ErrorResponse with a SQLSTATE field. An SSH identification string on port
  5432 is reported as SSH. Redis requires `+PONG`, `-NOAUTH`/`-WRONGPASS`/`-AUTH`, or a
  Redis-specific error, which stays LOW confidence (`ServiceProtocolValidationTest`).
- **Interrupted scans reported zeroed counters.** `ScanLease.abort` and `close` now
  count persisted results (`ScanRepository.storedCounts`) before writing the terminal
  state, so an interrupted scan keeps its real open/closed/filtered/error counts. A
  finished scan is still finalized exactly once (`InterruptedAccountingTest`).
- **`scan --discover` ignored explicit options.** Discovery-only mode now uses the same
  validated option set as a scan, so `--timeout`, `--interface` and `--max-targets`
  apply; the effective mode, timeout and interface are printed.
- **`--max-probes 0` became an internal failure.** It is now a usage error (exit 2).
- **Noncanonical addresses and non-ASCII digits were accepted.** `127.1`, integer-form
  IPv4, non-ASCII digits in targets, ports and numeric options, and DNS lookups hidden
  inside a CIDR block are rejected; internationalized host names are converted with
  IDN before lookup.
- **Locale-sensitive normalization.** Command, option, enum and preset normalization
  uses `Locale.ROOT`, so a Turkish locale no longer breaks `scan` or `--interface`.
- **Darwin was classified as Windows.** Both start with the letters "win" in a
  substring test; Windows detection now requires a `Windows`/`Win32`/`WinNT` prefix.
- **Neighbour-cache parsing could report the wrong host.** Both MAC notations are
  parsed (colon and hyphen, with or without leading zeros) and exactly six octets are
  required; an address must match a complete token, so `10.0.0.1` no longer matches
  `10.0.0.10`.
- **Default-route discovery could hang and misread localized output.** The command is
  bounded before its output is read, the lowest-metric default route wins, a zero
  gateway is skipped, and the Windows parser no longer depends on English headings.
- **Any IPv4 frame could be read as ARP.** The Ethernet type must be ARP (also behind
  one 802.1Q tag), with Ethernet hardware type, IPv4 protocol type, 6/4 address lengths
  and a request/reply operation (`ArpFrameValidationTest`).
- **TLS findings over-claimed.** An IP literal is compared only against an IP address
  SAN, so an IP scan of a name-based certificate no longer reports a hostname mismatch;
  server-auth extended key usage is checked (NPS-028), and a protocol blocked by JVM
  policy skips the second doomed legacy connection instead of opening it.
- **A TLS finding could land after the final flush.** Findings are computed before the
  completion lock and written inside it with their result, so none is lost.

### Verified

- `mvn -B clean verify`: 413 tests, 0 failures, 0 errors, 0 skipped.
- `./scripts/package.sh` and `./scripts/verify-dist.sh`: PASS (checksum, hygiene,
  extraction, JAR, help, exit codes, paths with spaces, launcher, SBOM, notices).
- Platform parsers, the interruption path and the new protocol checks are tested with
  deterministic fixtures only; no test contacts a public host and none needs root.

## 1.0.6 — 2026-12-04

Remaining release-evidence gaps. No CLI command, report format or stored scan was
removed; 1.0.2–1.0.5 databases still open and migrate in place.

### Live verification passed; raw capture hang and two ordering races fixed (2026-12-06)

#### Fixed

- **A raw scan could hang forever despite its timeout.** On Linux, `pcap_next_ex`
  blocked indefinitely on an idle live veth capture even with a 20 ms read
  timeout, so `drainUntil` never returned. Live verification's SIGQUIT thread
  dump located it. The capture handle is now non-blocking and
  `RawScanner.nextPacket` enforces the deadline with bounded polling; response
  drain, ARP resolution and the ARP sweep all use it. The 60s SIGQUIT bound in
  the harness turns any future hang into a failure with a thread dump.
- **Windows CI exposed a result/finish race.** A worker persisted a result and
  then counted it, so the final flush and stats snapshot could land between both
  steps (29 stored rows for 28 completed probes), and a straggler could write
  after completion. Acceptance and the completed counter are now serialised, and
  the final flush closes acceptance first.
- **Raw IPv6/loopback produced the wrong error when capture rights were
  missing.** `ScanCommand` probed the backend before parsing targets, so
  "permission denied" hid the accurate unsupported-target diagnosis. Targets are
  parsed and checked first; `RawScanner.ipv6Unsupported` and
  `loopbackUnsupported` are shared by the CLI and `scan` (`RawUnsupportedTargetTest`).
- **The interactive menu had no multicast entries and no automated coverage.** It
  now exposes mDNS/SSDP discovery through the same CLI dispatcher, and a
  scripted `MenuInput` drives every selection, default, validation error, EOF,
  Ctrl+C, dispatcher failure and exit (`InteractiveMenuTest`, 13 tests).
- **Doctor could not describe multicast discovery.** `MulticastCapability` reports
  membership capability per interface (up, multicast support, non-loopback,
  address family) without sending traffic, and doctor lists raw IPv6 and raw
  loopback as unsupported by the backend next to TCP Connect.

#### Verified

- **Raw live IPv4: PASS.** CI run `47609029775` (job `live-netns`, artifact
  `live-netns-log`) ran real SYN, ACK, FIN, NULL and XMAS probes over a veth
  pair in Linux namespaces against a real listening service, a closed port and an
  iptables-filtered port: open/closed/filtered/open\|filtered/unfiltered all
  matched the expected classification.
- **Live UDP: PASS** in the same run (open and closed ports).
- **Live mDNS and SSDP: PASS** in the same run: real PTR query/response and
  real M-SEARCH/response between network namespaces.
- **Live multicast on this macOS host: BLOCKED** (`No route to host`); raw on
  this host is **BLOCKED** (`/dev/bpf0` permission denied). `nps doctor`
  reports both accurately.
- **Interactive menu in a real terminal: PASS** (history, invalid selection,
  mDNS error and exit code 0).

### Live verification infrastructure and interactive menu (2026-12-05)

#### Fixed

- **The interactive menu had no automated coverage and no multicast entries.**
  `InteractiveMenu` now reads through a `MenuInput` abstraction: production keeps
  the JLine terminal, tests drive every selection, default, validation error, EOF,
  Ctrl+C and dispatcher failure deterministically. Entries 12 and 13 run mDNS and
  SSDP discovery through the same `scan --discover --multicast` command as the CLI,
  so the menu no longer lacks a capability the CLI has. A dispatcher failure and a
  non-zero exit code return to the menu instead of ending it.
- **A raw IPv6 or loopback target produced the wrong error on a host without
  capture rights.** `ScanCommand` probed the capture backend before parsing the
  targets, so "permission denied" hid the accurate unsupported-target
  diagnosis. Target parsing and the target-specific checks now run first,
  `RawScanner` exposes the shared `ipv6Unsupported`/`loopbackUnsupported`
  factories (used by both the CLI pre-check and `scan`), and an explicit
  `--fallback tcp-connect` still applies and is recorded as `tcp-connect`.
  Verified locally: both targets exit 3 with the documented message and the
  TCP Connect alternative. `RawUnsupportedTargetTest` (3) covers it.
- **`nps doctor` could not describe what multicast discovery needs.** It now
  reports multicast membership capability per interface (up, multicast support,
  non-loopback, address family) without sending any traffic, and names the reason
  when no usable interface exists. Raw IPv6 and raw loopback are reported as
  unsupported by this backend next to TCP Connect, instead of an unqualified
  "not available" list.

#### Added

- `scripts/integration-live.sh` and `scripts/live_responders.py`: an opt-in Linux
  namespace harness with a real listening TCP service, a closed port, an
  iptables-filtered port, a UDP echo, an mDNS responder and an SSDP responder. It
  runs real SYN/ACK/FIN/NULL/XMAS/UDP scans and real mDNS/SSDP queries and exits
  0 (verified), 77 (BLOCKED with the exact prerequisite) or 1 (failed).
- A manual, privileged `.github/workflows/raw-live.yml` job runs that harness; a
  BLOCKED precondition fails the job on purpose so the missing requirement stays
  visible instead of turning green.
- `InteractiveMenuTest` (13), `MulticastCapabilityTest` (8) and
  `RawBackendStatusTest` (2).

### Feature completion (2026-12-05)

#### Fixed

- **The DNS pool could grow without limit.** `DnsResolver` used
  `Executors.newCachedThreadPool`, so every slow or malicious name could add a
  thread. It now runs a fixed worker set (8 by default) with a bounded queue
  (256) and an abort policy: a submission beyond both limits is rejected with a
  saturation error instead of growing the pool, each lookup is bounded by its
  timeout and cancelled when it expires, and `close()` drains the pool. Reverse
  lookups use the same bounds and return no name instead of failing a scan.
  `--dns-timeout` is now configuration-only; `scan` no longer accepts (and
  therefore no longer ignores) it.
- **Reverse DNS was implemented but never used.** `--reverse-dns` resolves each
  target once, keeps the original hostname and address, and adds the PTR name to
  the summary and the txt/json/xml reports. Failure, timeout and saturation
  never fail the scan. Schema migration 3 adds `scan_targets.reverse_name`.
- **Elapsed time used the wall clock and was not shown.** Progress now shows
  percent, completed/planned probes, open/closed/uncertain ports, rate, elapsed
  time and ETA. Elapsed comes from `ElapsedTimer` (`System.nanoTime()`), the ETA
  is `--` when the rate is unstable, and a renderer failure cannot stop a scan.
- **A raw scan could only fail when the backend was unusable.**
  `--fallback tcp-connect` is an explicit opt-in. The requested and actual
  techniques are stored separately (`scans.requested_technique`, migration 3),
  shown as `syn -> tcp-connect (fallback)` by `history`, the summary and the
  reports, and connect results are never labelled as raw results.
- **`nps doctor` did not list native dependencies or unavailable features.** It
  now reports pcap4j/libpcap status and the features this platform cannot provide
  (raw IPv6, loopback raw scanning, non-Ethernet MAC discovery).

#### Added tests

- `DnsResolverTest` (10): worker/queue bounds, saturation rejection, timeout,
  interrupted caller, shutdown, forward/reverse cache, family filtering, PTR
  success, missing PTR and reverse timeout.
- `ElapsedTimerTest` (3): monotonic elapsed, backwards clock clamp, monotonic
  growth.
- `ProgressRenderTest` (4): elapsed time and ratio, unreliable ETA, no colour,
  degenerate snapshot.
- `ScanEngineTest` gains one regression where the progress renderer throws: the
  scan still completes and its result is stored.
- `RawFallbackTest` (5): available backend, missing prerequisite, explicit
  fallback provenance, invalid fallback value, socket techniques.
- `TargetTest` (4): reverse name never replaces the hostname, missing reverse
  name, scope id stripping, requested/actual technique separation.
- `ReportProvenanceTest` (4): JSON, XML and txt provenance plus the stable CSV
  schema.
- `MigrationTest` now verifies migrations `1, 2, 3` and builds genuinely old
  fixtures by dropping the new columns before migrating.

### Fixed

- **A discovery socket closed by cancellation/expiry was reported as an
  unresponsive host.** `DiscoveryService` caught the resulting `SocketException`
  as a remote TCP result. It now checks the lifecycle and returns an
  unsuccessful/unchecked probe with the terminal reason, so a cancelled or
  expired target is never "offline".
- **Cancellation could block the discovery phase until a probe returned.** The
  main discovery thread waited on `future.get(remaining)`, which has no bound
  when no `--max-duration` is set; a user cancel was only observed when the
  probe happened to finish. It now waits in bounded 250 ms slices and re-checks
  cancellation/expiry between them. The slices re-check the existing lifecycle
  and are not a new per-probe budget.
- **The discovery registry was drained only if a timer thread ran.**
  `DiscoveryService` now enforces the scan deadline itself after the phase, so a
  passed `--max-duration` closes every registered discovery socket even when
  the deadline timer never ran.
- **Multicast discovery had no operation budget.** `nps scan --discover
  --multicast` now uses a separate `discovery.MulticastBudget`: one request per
  joined group, at most 4096 accepted replies, at most 8 MiB of accepted reply
  bytes and one command deadline. Dropped replies are counted and printed, and
  the planned maximum plus the operations actually acquired are printed.
- **The discovery phase could finish up to 1 ms before the scan deadline.**
  `DiscoveryService` rebuilt its phase deadline from
  `ScanControl.remainingMillis()`, which truncates to whole milliseconds, and
  `awaitProbe` sliced with the same truncation. Discovery could therefore
  return "not checked" while the control was still `RUNNING` and never expire
  it. The phase now uses the authoritative absolute
  `ScanControl.deadlineNanos()` and nanosecond slices;
  `DiscoveryDeadlineTest` is the regression check.
- **A failed database open leaked its SQLite connection.** When the first
  `PRAGMA` failed (for example on a corrupt file), the `Database` constructor
  threw without closing the connection it had just opened. On Windows that open
  handle blocked `@TempDir` cleanup. The constructor now closes the partially
  opened connection, keeps the original exception and attaches a cleanup failure
  as suppressed; `MigrationTest` deletes the corrupt database on Windows as the
  regression check.
- **`AppConfigTest` asserted a macOS-only identity.**
  `assertEquals(isMac(), isMac() || isWindows() || isLinux())` can only pass
  on macOS, so the suite failed on Linux and Windows. It now asserts exactly
  one supported family on the host, and verifies detection and data-directory
  selection for macOS, Windows and Linux with deterministic platform inputs.

### Added tests

- `DiscoveryDeadlineTest` (2): a deterministic blocked-TCP fixture proves the
  discovery deadline closes the registered socket, cancels the worker, prevents
  another probe, records the target as unchecked (never unresponsive), bounds
  executor termination, and that a mid-connect cancellation does the same.
- `MulticastBudgetTest` (5): the group-request bound, the reply-count bound,
  the total-byte bound (independent of count), empty/invalid message rejection
  and a terminal control that sends and reads nothing.
- `DiscoveryAccountingTest` (2): ICMP and TCP discovery charge the separate
  discovery budget (`discovery-icmp`, `discovery-tcp`).
- `OperationAccountingTest` (5): UDP transport, service detection, TLS
  inspection plus both legacy attempts, the plan ceiling and the end-to-end
  `ScanStats` planned/actual counters are all charged.

### Added documentation

- `docs/RESOURCE_LIFECYCLE.md`: permanent audit of every production network
  resource (TCP/UDP/TLS/multicast sockets, raw capture handles, executors and
  blocking reads) with owner, registration, timeout, cancellation, closure path
  and regression test, plus the defects fixed here.

### Verified here

- `mvn -B clean verify`: **279 tests, 0 failures, 0 errors** on macOS Apple
  Silicon with Java 21.
- Release JAR, ZIP, SHA-256, SBOM and extracted-source verification.
- Dependency scan of the 1.0.6 SBOM with the OSV.dev querybatch API
  (`scripts/osv-scan.py`); report retained in `reports/osv-1.0.6.txt`.
- Not verified here: Windows/Linux execution, GitHub Actions (no repository),
  live raw capture (BPF denied) and live multicast (no route).

## 1.0.5 — 2026-12-04

Final engineering completion. No CLI command, report format or stored scan was
removed; 1.0.2, 1.0.3 and 1.0.4 databases still open and migrate in place.

### Fixed

- **`ScanControl` enforces deadlines itself.** `isExpired()`, `reachedTerminal()`,
  `remainingMillis()`, `effectiveTimeoutMillis(...)`, `register(...)` and
  `checkpoint()` now detect a passed deadline, atomically move
  `RUNNING -> EXPIRED` and drain the registry, so correctness no longer depends
  on the scheduled timer running on time. Resource closure always happens
  outside the lifecycle lock; a registration racing with a passed deadline closes
  itself instead of leaking. Terminal states are irreversible and distinct:
  a user cancel stays `CANCELLED` and an expiry stays `EXPIRED`, even when
  `cancel()`, `expire()` or `setDeadline()` are called afterwards.
- **`DiscoveryService` follows the scan lifecycle.** Cancellation *and expiry*
  are checked before every discovery operation, every controllable socket is
  registered with `ScanControl`, connect/ICMP/read timeouts are narrowed to the
  remaining deadline, and the active socket is closed on cancellation/expiry.
  ICMP/TCP discovery uses one coherent overall deadline instead of a per-future
  timeout, stops submitting after terminal state, cancels outstanding futures,
  interrupts workers and shuts the executor down within a bounded interval.
  Discovery probes reserve an operation from the discovery runtime budget.
- **ARP discovery is lifecycle-aware.** The raw scanner is registered with
  `ScanControl`, `arpSweep(...)` gained a control/runtime overload, no request
  is sent after cancellation/expiry or budget exhaustion, the capture is bounded
  by the remaining deadline, and the capture handle releases the interface and
  source port on every exit path.
- **Unattempted hosts are no longer "offline".** `DiscoveryResult` now keeps
  `unchecked` targets (cancelled, expired, budget-exhausted or errored) apart
  from `unresponsive` ones, and `ScanEngine` reports them as "not checked"
  rather than as an unresponsive host. The scan summary and `--discover` output
  print that third state.
- **Discovery operations are budgeted.** `ProbeBudget.discoveryOperations(...)`
  plans ICMP/TCP/ARP discovery operations with saturating arithmetic, the
  engine creates a separate bounded discovery runtime budget, every discovery
  probe acquires before it starts, and `ScanStats`/`Summary` report planned and
  actual discovery operations next to port-scan operations.
- **`--max-duration` applies to every mode.** `ScanCommand` validates the
  duration (non-negative, at most 7 days), installs one overall deadline and
  timer before `--multicast`, `--discover` and normal scans, and shuts the timer
  down in an outer `finally` that covers database-open failure,
  initialization failure, scan failure, export failure and normal completion.
  `nps resume` now supports `--max-duration` with the same semantics.
- **Executor shutdown after terminal state.** `ScanEngine` uses
  `shutdownNow()` immediately when the control is terminal (dropping queued
  work) and graceful `shutdown()` for normal completion. A slow scan (rate
  limit or long per-probe timeouts) is no longer truncated by a fixed 5 s
  grace period and then reported as `complete`: normal completion waits for
  every worker, bounded by the remaining deadline when one is set. Thread
  interruption is recorded as `INTERRUPTED`, not as `CANCELLED`, and dropped
  probes are counted as skipped.
- **Rate limiter pacing.** `RateLimiter` no longer resets a long spacing
  interval when the wait exceeds 250 ms, which doubled the effective probe rate
  at low `--rate` values. `ScanEngine` and `RawScanner` re-check the control
  after a rate-limiter wait, so a wait that outlives cancellation/expiry never
  sends another probe.
- **Process shutdown finalizes the active scan.** The shutdown hook cancels the
  control and `ScanRepository.close()` records an unfinished active scan as
  `INTERRUPTED` and releases the lease, so a SIGINT or JVM shutdown cannot
  leave a scan permanently `RUNNING`.
- **Multicast discovery bounds and terminal checks.** Rediscovery returns
  immediately once the control is terminal and stops collecting at a bounded
  response count, so a flood cannot exhaust memory.

### Added tests

- `DiscoveryLifecycleTest`: cancelled/expired ICMP-TCP discovery, cancelled ARP
  discovery, and unattempted hosts reported as unchecked rather than offline.
- `ScanControlRaceTest`: a passed deadline transitions without the scheduler,
  expiry closes registered resources, terminal states are irreversible and
  cancellation is not rewritten by expiry.
- `LeaseLifecycleTest`: `repository.close()` finalizes an unfinished scan as
  `INTERRUPTED` and releases the lease.
- `RateLimiterTest`: low-rate spacing is honoured (no doubled rate) and
  unlimited probing is not throttled.
- `ScanEngineTest`: an interrupted scan records `INTERRUPTED`, stops promptly
  and counts dropped probes as skipped.
- `RuntimeBudgetTest`: discovery operation planning for PING/TCP/ARP/NONE with
  saturating arithmetic.

### Verified here

- `mvn -B test`: **265 tests, 0 failures, 0 errors** on macOS Apple Silicon.
- Release JAR, ZIP, SHA-256, SBOM and extracted-source verification.
- Not verified here: Windows/Linux execution, GitHub Actions (not executed),
  live raw capture (BPF denied) and live multicast discovery.

## 1.0.4 — 2026-12-03

Runtime-safety hardening. No CLI command, report format or stored scan was
removed; 1.0.2 and 1.0.3 databases still open and migrate in place.
