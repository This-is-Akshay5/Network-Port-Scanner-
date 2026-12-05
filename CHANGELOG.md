## 1.0.6 — 2026-12-04

Remaining release-evidence gaps. No CLI command, report format or stored scan was
removed; 1.0.2–1.0.5 databases still open and migrate in place.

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
