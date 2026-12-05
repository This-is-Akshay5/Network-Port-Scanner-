# Resource lifecycle audit

Every production network resource is listed here with its owner, how it joins the
scan lifecycle, its timeout, its cancellation/expiry behaviour, its closure path
and the automated regression test that covers it. A resource is only added to
this table once it is registered with `ScanControl` before it is used.

## Shared invariants

1. **Register before use.** Every socket, capture handle and multicast socket is
   registered with `ScanControl` before it opens, connects, joins a group or
   reads. `register()` shares one lock with `cancel()`/`expire()`: a resource
   registered after a terminal state is closed immediately, and a registration
   racing with a passed deadline closes itself.
2. **Close exactly once, outside the lock.** A `Registration` removes itself from
   the registry before closing the resource, so normal completion, failure,
   cancellation and repeated cleanup are all safe. Resource closure always runs
   outside the lifecycle lock, so a slow close cannot deadlock a worker.
3. **Terminal states are irreversible.** `RUNNING → CANCELLED` and
   `RUNNING → EXPIRED` never reverse, and cancellation is never rewritten by a
   later expiry (or the reverse).
4. **No new work after a terminal state.** No connect, retry, service probe,
   TLS handshake, raw packet or multicast group starts after the control is
   terminal, including after a rate-limiter wait.
5. **One coherent deadline.** Each phase computes a single deadline
   (`ScanControl.setDeadline` or the phase's overall budget) and narrows every
   connect/read/receive timeout to the time that remains. Per-future timeouts are
   not accumulated.
6. **Budgets acquire before the operation.** The scan runtime budget, the
   separate discovery runtime budget and the separate multicast budget are all
   acquired before the network operation starts.

## Resources

| Resource | Owner | Registration | Timeout | Cancellation / expiry | Closure path | Regression test |
| --- | --- | --- | --- | --- | --- | --- |
| `java.net.Socket` (TCP connect probe) | `scanner.tcp.TcpConnectScanner`, one per probe | `control.register(raw)` before `connect()` | `connect(timeout)`; timeout narrowed by `effectiveTimeoutMillis(...)` | The control closes the socket, so a blocked `connect()` fails immediately; the terminal cause is reported instead of `CLOSED`/`FILTERED` | `try (Socket socket = raw)` plus `registration.close()` in `finally`; both idempotent | `TcpConnectScannerTest`, `ScanControlRaceTest`, `DeadlineTest`, `ScanEngineTest` |
| `java.net.Socket` (TCP discovery probe) | `discovery.DiscoveryService.tcpProbe`, one per target probe | `control.register(socket)` before `connect()` | `min(timeoutMs, remaining deadline)` | A close by cancellation/expiry fails the connect; `interruptionReason(...)` then reports **unsuccessful/unchecked**, never "unresponsive" | `registration.close()`/`socket.close()` in `finally`; the discovery phase drains the registry on the scan deadline | `DiscoveryDeadlineTest`, `DiscoveryLifecycleTest` |
| `java.net.DatagramSocket` (UDP probe) | `scanner.udp.UdpScanner`, one per attempt | `control.register(socket)` before `connect()`/`send()` | `setSoTimeout(effectiveTimeoutMillis(...))`; attempts = `retries + 1`, each attempt also re-checks the control | A close by cancellation/expiry unblocks `receive()`; the terminal cause is reported, and silence is never turned into OPEN/CLOSED | `registration.close()`/`socket.close()` in `finally` | `UdpScannerTest`, `OperationAccountingTest`, `ScanCancellationTest` |
| `javax.net.ssl.SSLSocket` (primary TLS inspection) | `detection.TlsInspector.inspect` | `control.register(socket)` before `connect()`/`startHandshake()` | `connect(effectiveTimeoutMillis(...))`, `setSoTimeout(...)` | A close by cancellation/expiry fails the handshake; no legacy probe follows a terminal control | `registration.close()`/`socket.close()` in `finally` | `TlsInspectionTest`, `OperationAccountingTest` |
| `javax.net.ssl.SSLSocket` (legacy TLS 1.1 and 1.0, at most two) | `detection.TlsInspector.probeLegacyProtocols` | `control.register(socket)` before each connect | `connect(effectiveTimeoutMillis(...))`, `setSoTimeout(...)` | The loop stops on a terminal control or an exhausted budget; each socket is closed per iteration | `registration.close()`/`socket.close()` in `finally` per iteration | `TlsInspectionTest`, `OperationAccountingTest` |
| `java.net.MulticastSocket` (mDNS/SSDP discovery) | `discovery.MulticastDiscovery.collect`, one per joined group | `control.register(socket)` before `joinGroup()`/`send()` | `setSoTimeout(min(200 ms, remaining))` inside the single command deadline | A close by cancellation/expiry unblocks `receive()`; the loop stops on a terminal control; `leaveGroup` is best effort | `registration.close()`/`socket.close()` in `finally`; `leaveGroup` then close | `MulticastBudgetTest`, `MulticastDiscoveryTest`; live multicast **not verified** on this host (no route) |
| `org.pcap4j.core.PcapHandle` and the live `PcapNetworkInterface` handle | `scanner.raw.RawScanner`, one per raw scan or ARP sweep | `control.register(scanner)`; `RawScanner.close()` closes the handle | `getNextPacketEx()` read timeout `20–200 ms`; drain loops bounded by the deadline; `arpSweep` bounded by `remainingMillis()` | The control closes the handle, so an in-flight read fails and the loop stops; unsent ports are reported as "probe not sent", never as a timeout | `try (RawScanner scanner = ...)`; `close()` closes the handle and always releases the reserved source port | `TcpProbeTest`, `RawPacketTest`, `ScanCancellationTest`; live capture **not verified** here (BPF denied) |
| Worker `ThreadPoolExecutor` (port probes) | `scanner.ScanEngine.runSocket` | Created per scan, after discovery and the backend check | Caller-runs backpressure; queue capped at `max(16, workers × 2)` | Terminal state or failure ⇒ `shutdownNow()`; normal completion ⇒ `shutdown()` and a wait bounded by the remaining deadline (no 5 s truncation) | `try`/`finally` always shuts down; the outer `finally` shuts down again after failure | `ScanEngineTest`, `OperationAccountingTest` |
| Discovery `ExecutorService` | `DiscoveryService.icmpTcpDiscovery` | One pool per phase, size `min(32, targets)` | Probe timeout narrowed to the remaining deadline | Futures are `cancel(true)`; the wait re-checks the lifecycle every ≤ 250 ms; `shutdownNow()` and `awaitTermination(2 s)` | `finally` cancels every future and shuts the pool down | `DiscoveryDeadlineTest`, `DiscoveryLifecycleTest` |
| Progress `ScheduledExecutorService` | `ScanEngine.run` | One per scan | `scheduleAtFixedRate` every 400 ms; a renderer exception is contained | Interrupted by `shutdownNow()` | `finally` shuts it down before the sink flush | `ScanEngineTest` |
| DNS `ThreadPoolExecutor` | `network.DnsResolver`, one per process | Created with fixed workers and a bounded queue | Per-lookup `get(timeoutMs)`; every expiry cancels the future | `close()` calls `shutdownNow()` and waits a bounded second; a rejected submission is a `ResolutionException` naming the saturation; reverse lookups return empty instead of failing a scan | Closed by `NpsApplication` in `finally`; both caches are cleared | `DnsResolverTest` (10: bounds, saturation, rejection, timeout, cancellation, shutdown, cache, reverse) |
| Deadline `ScheduledExecutorService` | `cli.commands.ScanCommand` | Created before `--multicast`, `--discover` or a scan when `--max-duration > 0` | One schedule at the requested duration | Fires `control.expire()`, which closes every registered socket | `shutdownNow()` in the inner and outer `finally` (database failure, init failure, scan failure, export failure, normal completion) | `DeadlineTest`, `ScanCancellationDeadlineTest` |
| Blocking reads and receives (`Socket` input stream, `MulticastSocket.receive`, `PcapHandle.getNextPacketEx`) | The owning probe or capture loop | The owning socket/handle is registered first | `SO_TIMEOUT`/`setSoTimeout` narrowed to the remaining deadline; byte caps: 4096 (banner), 8192 (UDP datagram), 9000 (mDNS), 8192 (SSDP) | Closing the registered socket unblocks the read; loops also check `terminal(control)` and the deadline | The read returns an error, the probe returns, and the owning resource closes | Per-resource tests above |

## Defects found and fixed by this audit (1.0.6)

- **A discovery socket closed by cancellation or expiry was reported as an
  unresponsive host.** `DiscoveryService.tcpProbe` caught the resulting
  `SocketException` as a remote result. It now checks the lifecycle and returns
  an unsuccessful/unchecked probe, so a cancelled host is never "offline".
- **A cancellation could block until the probe returned.** The main discovery
  thread waited on `future.get(remaining)`, which has no deadline when no
  `--max-duration` is set. It now waits in bounded slices and re-checks the
  lifecycle, so cancellation stops the phase promptly.
- **The registry was drained only if a timer thread ran.** The discovery phase
  now enforces the scan deadline itself, so a passed deadline closes every
  registered socket even when no timer fired.
- **Multicast had no operation budget.** It now has its own
  `discovery.MulticastBudget`: one request per group, a reply-count bound, a
  total reply-size bound and the command deadline, with planned/actual counts
  printed by `nps scan --discover --multicast`.
- **The discovery phase rebuilt its deadline from rounded milliseconds.**
  `DiscoveryService` derived the phase deadline from
  `ScanControl.remainingMillis()` (whole milliseconds) and sliced with the same
  truncation, so it could return "not checked" up to 1 ms before the scan
  deadline and leave the control `RUNNING`. It now consumes
  `ScanControl.deadlineNanos()` directly and waits in nanosecond slices, so the
  scan deadline and the phase deadline are the same instant.
- **A failed database open leaked its connection.** The `Database`
  constructor opened SQLite, then threw from a failing `PRAGMA` without closing
  the connection. On Windows the open handle blocked deleting the corrupt
  database and its temporary directory. The constructor now closes the
  partially opened connection, preserving the original failure.
- **The DNS pool could grow without limit.** `DnsResolver` used
  `Executors.newCachedThreadPool`, so many slow or malicious names created
  threads without bound. It now uses a fixed worker count with a bounded queue
  and an abort policy: a submission beyond both limits is rejected with a
  saturation error, and reverse lookups skip instead of failing the scan.
- **Progress used the wall clock and hid elapsed time.** Elapsed duration came
  from `Instant.now()`, so a clock change could skew it, and the progress line
  did not show elapsed time at all. `ElapsedTimer` now reads `System.nanoTime()`
  and the renderer shows elapsed time next to the ETA.

## Limits

Raw capture, ARP and live multicast still require privileges or a multicast
route that this build host does not grant, so their live lifecycle is not
reported as verified here. See `docs/RAW_VERIFICATION.md` for the exact manual
procedure.
