# NPS — Network Port Scanner

A console network port scanner written in Java 21. NPS scans IPv4 and IPv6 targets
with TCP connect, UDP and raw packet (SYN/ACK/FIN/NULL/XMAS) techniques, discovers
live hosts, identifies services from banners and protocol probes, records findings,
and stores every scan in SQLite so it can be resumed, compared, filtered and
exported.

NPS is an independent tool. It does not promise Nmap command-line compatibility.

> Scan only networks and hosts you own or are explicitly authorised to test.

## Verification status

This release is explicit about what was shown to work and where.

| Area | Status |
| --- | --- |
| TCP connect scan | Implemented, unit-tested, integration-tested (loopback fixtures) |
| UDP scan | Implemented, unit-tested, integration-tested (loopback fixtures) |
| Raw SYN/ACK/FIN/NULL/XMAS packet construction | Implemented, unit-tested (outgoing frames + checksums) |
| Raw live send/receive | **Verified live (CI run 47609029775)**: real SYN/ACK/FIN/NULL/XMAS segments over veth in Linux namespaces, classified open/closed/open\|filtered/filtered; **BLOCKED on this macOS host** (BPF denied), manual procedure in `docs/RAW_VERIFICATION.md` |
| Scoped IPv6 targets | Implemented, unit-tested |
| Raw IPv6 scanning | **UNSUPPORTED BY THIS BACKEND**: NDP next-hop resolution and IPv6 pseudo-header checksums are not implemented; rejected before scanning with `--scan-type tcp-connect` suggested and reported by `nps doctor` |
| Raw loopback scanning | **UNSUPPORTED BY THIS BACKEND**: loopback uses `DLT_NULL`, not Ethernet framing; rejected with `--scan-type tcp-connect` and reported by `nps doctor` |
| Service detection (banners, HTTP, TLS, MySQL, PostgreSQL, Redis, Docker, Elasticsearch, memcached, RDP) | Implemented, integration-tested on loopback |
| TLS certificate inspection | Implemented, integration-tested with keytool fixtures |
| Security analysis (protocol-aware) | Implemented, unit-tested |
| SQLite persistence and resume | Implemented, integration-tested |
| Coverage-aware scan comparison | Implemented, unit-tested and integration-tested via real scans (technique/state matrix) |
| Schema migrations (1.0.1 → 1.0.6) | Implemented, unit-tested (upgrade, rollback, newer-schema refusal) |
| Bounded DNS resolution | Implemented, unit-tested (`DnsResolverTest`: concurrency and queue bounds, rejection, timeout, cancellation, shutdown) |
| Reverse DNS presentation (`--reverse-dns`) | Implemented, unit-tested; opt-in, bounded by the DNS timeout, never fails a scan |
| Live progress (percent, states, rate, elapsed, ETA) | Implemented, unit-tested (`ProgressRenderTest`, `ElapsedTimerTest`); elapsed uses a monotonic clock |
| Explicit raw-to-connect fallback (`--fallback tcp-connect`) | Implemented, unit-tested (`RawFallbackTest`); requested and actual techniques are stored separately |
| Probe plan, operation ceiling and `--max-duration` | Implemented, unit-tested; deadline closes active sockets |
| Multicast discovery (mDNS/SSDP) | **Verified live (CI run 47609029775)**: real mDNS PTR query/response and SSDP M-SEARCH/response over veth; **BLOCKED on this macOS host** (no multicast route) |
| Multicast capability reporting | Implemented (`MulticastCapability`); `nps doctor` reports membership capability without sending traffic |
| Interactive menu | Automated navigation/validation/cancellation tests (`InteractiveMenuTest`) **and** a real JLine terminal session (history, invalid selection, mDNS discovery error and exit) **PASS on this host**; a full walkthrough in every terminal type is still required |
| Multicast command operation budget | Implemented, unit-tested (`MulticastBudget`: group requests, reply count, reply bytes; planned/actual printed) |
| Discovery deadline regression | Implemented, unit-tested (`DiscoveryDeadlineTest`: blocked probe, sockets closed, workers cancelled, target unchecked) |
| Resource lifecycle audit | Documented in `docs/RESOURCE_LIFECYCLE.md` (owner, registration, timeout, cancellation, closure path and regression test per resource) |
| Scan lease, concurrency and persistence isolation | Implemented, unit-tested (rejected scans never re-bind results) |
| Cancellation/socket registration | Implemented, unit-tested (atomic register vs cancel/expiry, idempotent cleanup) |
| Runtime network-operation budget | Implemented, unit-tested (thread-safe, saturating, enforced at operation start) |
| UDP / service detection / TLS deadlines | Implemented, unit-tested (registered sockets, no probe after expiry) |
| ScanLease terminal state | Implemented, unit-tested (close/abort never leaves RUNNING, finish is write-once) |
| Multicast response identity | Implemented, unit-tested (per-record mDNS, USN+ST SSDP; no sender-only dedup) |
| Terminal output sanitisation | Implemented, unit-tested (ANSI/OSC/BEL/bidi/line injection) |
| Evidence classes for security findings | Implemented, unit-tested (exposure, authentication, weakness) |
| Exports: txt, csv, json, xml, grepable | Implemented, unit-tested (injection/XXE/permissions) |
| SBOM and notices | Generated by the build and shipped in the ZIP (CycloneDX 1.5, 9 components) |
| Dependency vulnerability scan | OSV.dev querybatch on the packaged SBOM (`scripts/osv-scan.py`); report retained in `reports/` |
| SQLite upgrade | Xerial 3.54.1.0 (SQLite 3.54.1) with migration and permission tests |
| macOS Apple Silicon | Build, full test suite and launchers run on this platform |
| macOS Intel | CI runner `macos-13` configured; **not run here** |
| Windows 10/11 x64 | CI runner `windows-latest` configured; `nps.cmd` statically reviewed; **not run here** |
| Linux | CI runner `ubuntu-latest` configured; **not run here** |
| CI workflow | Defined and syntax-checked; **not executed** - no CI job is reported as passing |
| Runtime registration/cancellation tests | Unit-tested (`ScanControlRaceTest` 8, `RuntimeBudgetTest` 3) |
| Lease terminal-state tests | Unit-tested (`LeaseLifecycleTest` 5) |
| Windows launcher (`nps.cmd`) | Reviewed and unit-checked; **not executed** on Windows |
| Linux launcher | Covered by CI definition; **not executed** here |

"Compiles" is not treated as "verified": live raw scans and CI runs are reported
in the release report only when they actually happened.

## Requirements

- Java 21 or newer (`java -version`)
- Maven 3.9+ to build from source
- Optional for raw packet scanning: `libpcap` (Linux/macOS) or Npcap (Windows)
  plus the privileges needed to capture packets (root on Linux, Administrator on
  Windows, BPF access group on macOS)

TCP connect scanning, UDP scanning, service detection and persistence need no
elevated privileges.

## Supported platforms

| Platform | Ordinary scans | Raw packet scans | Notes |
| --- | --- | --- | --- |
| macOS Apple Silicon (arm64) | Supported | Supported with BPF access | libpcap ships with macOS |
| macOS Intel (x64) | Supported | Supported with BPF access | CI runner `macos-13` |
| Windows 10/11 x64 | Supported | Supported with Npcap | Npcap must be installed in WinPcap API-compatible mode |
| Linux x64/arm64 | Supported | Supported as root or with CAP_NET_RAW | CI runner `ubuntu-latest` |

No ARM64 macOS hosted runner limitation applies: `macos-14` is the ARM64 runner
used by CI.

## Build and test

```bash
./scripts/build.sh          # clean build + full test suite + executable JAR
mvn -B test                 # tests only
./scripts/run.sh --help     # build on demand, then run
```

The shaded JAR is written to `target/NPS-Network-Port-Scanner-1.0.6.jar`. It bundles
all runtime dependencies, so it can be copied anywhere Java 21 is installed.

Tests use loopback TCP/UDP/HTTP/TLS fixtures with ephemeral ports. They never
contact a public website, and raw packet tests build and parse frames in memory, so
they run without libpcap or privileges.

Live raw and multicast verification is separate and opt-in:
`./scripts/integration-live.sh` builds an isolated Linux veth topology with a
listening TCP service, a closed port, a firewall-filtered port, a UDP echo, an
mDNS responder and an SSDP responder, then runs real SYN/ACK/FIN/NULL/XMAS/UDP
scans and mDNS/SSDP queries. It exits 0 (verified), 77 (BLOCKED, with the exact
missing prerequisite) or 1 (a live check failed). It is never part of the default
Maven build; `.github/workflows/raw-live.yml` runs it in a manual privileged job.

## Quick start

```bash
# TCP connect scan of the 1000 most common ports on one host
java -jar NPS-Network-Port-Scanner-1.0.6.jar scan --target example.local --top-ports 1000

# Scan a port range on a subnet with service detection
java -jar NPS-Network-Port-Scanner-1.0.6.jar scan --target 192.168.1.0/24 \
    --ports 1-1024 --service-detection

# UDP scan of DNS, DHCP and NTP
java -jar NPS-Network-Port-Scanner-1.0.6.jar scan --target 192.168.1.10 \
    --ports 53,67,123 --scan-type udp

# Discover responsive hosts only
java -jar NPS-Network-Port-Scanner-1.0.6.jar scan --target 10.0.0.0/24 --discover

# Review, export and compare stored scans
java -jar NPS-Network-Port-Scanner-1.0.6.jar history
java -jar NPS-Network-Port-Scanner-1.0.6.jar export --scan-id 3 --format json \
    --output reports/scan3.json
java -jar NPS-Network-Port-Scanner-1.0.6.jar compare --first 1 --second 3

# Run without arguments for the numbered interactive menu
java -jar NPS-Network-Port-Scanner-1.0.6.jar
```

`scan` is the default command when options are supplied, so `nps --target ...` works.

## Commands

| Command | Purpose |
| --- | --- |
| `scan` | Run a scan (default when options are supplied). |
| `resume --scan-id <id>` | Continue an interrupted scan without repeating finished work. |
| `history [--limit <n>]` | List stored scans with status, target count and open ports. |
| `compare --first <id> --second <id>` | Show ports opened, closed and changed between two scans. |
| `export --scan-id <id> --format <fmt> [--output <path>]` | Export a stored scan. |
| `delete --scan-id <id> --yes` | Delete a scan and all of its results. |
| `config [--set key=value]` | Show or update persisted configuration. |
| `doctor` | Report platform, privileges, libpcap/Npcap and database status. |
| `interactive` | Numbered menu mode (default with no arguments). |

## Targets

`--target` accepts a single value or a comma-separated list containing any mix of:

- IPv4 and IPv6 addresses: `192.168.1.10`, `2001:db8::1`, `fe80::1%en0`
- Hostnames: `example.local`, `mail.example.com`
- IPv4 ranges: `192.168.1.10-50`, `192.168.1.10-192.168.1.20`
- CIDR blocks: `192.168.1.0/24`, `2001:db8::/126`

`--targets-file <path>` reads a hostlist: one target per line, `#` starts a comment
and blank lines are ignored.

Expansion is bounded:

- `--max-targets <n>` (default 256, maximum 1,000,000) refuses oversized expansion
  with an error; the scan never silently truncates a target list or runs partially.
- IPv4 prefixes shorter than `/8` and IPv6 prefixes shorter than `/48` are rejected
  as unrestricted, even with a large `--max-targets`.
- A single IPv4 range may produce at most 65,536 addresses.

DNS resolution is bounded too: lookups run in a fixed pool (8 concurrent, 256
queued by default) with one timeout per lookup, and a full pool rejects the lookup
with a clear error instead of growing unbounded threads. `--dns-timeout` is a
configuration key (`nps config --set dns-timeout=3000`), not a scan flag.

With `--reverse-dns`, each target's PTR name is resolved once through the same
bounded pool and shown by `scan`, `resume`, the summary and the txt/json/xml
reports. The original hostname and the address are preserved; a missing, failed or
timed-out reverse lookup leaves the target unchanged and never fails the scan.
Reverse DNS is off by default because it adds latency.

## Ports

- `--ports 22,80,443,1000-2000` — explicit list and ranges
- `--top-ports common|100|1000` — built-in presets (36, 100 or 1000 ports)
- no port option — the configured `default-ports` specification (`common`)

The full range `1-65535` is accepted but takes a long time against filtered hosts.

## Scan techniques

| `--scan-type` | Protocol | Privileges | Notes |
| --- | --- | --- | --- |
| `tcp-connect` (default) | TCP | none | Completes the handshake; works through proxies. |
| `udp` | UDP | none | Protocol-specific probes; silence is inconclusive. |
| `syn` | TCP | raw | Half-open; needs libpcap/Npcap and capture rights. |
| `ack` | TCP | raw | Maps firewall behaviour, never identifies listeners. |
| `fin`, `null`, `xmas` | TCP | raw | Evade simple filters; silence means open or filtered. |

Raw flag sets are explicit: SYN = SYN, ACK = ACK, FIN = FIN, NULL = no flags and
XMAS = FIN+PSH+URG. Raw scanning supports IPv4 only; `--protocol` may be given
explicitly, otherwise it is inferred from `--scan-type`. See
[docs/SCAN_TECHNIQUES.md](docs/SCAN_TECHNIQUES.md).

IPv6 targets with a raw technique are rejected before the scan starts with a clear
message pointing at `--scan-type tcp-connect`. IPv6 TCP connect and UDP scanning are
fully supported. Loopback interfaces are not supported for raw scanning, because they
do not use Ethernet framing. `nps doctor` states both as unsupported by this
implementation, together with the mDNS/SSDP multicast membership report.

## Raw networking prerequisites

`nps doctor` reports whether raw capture actually works:

- **macOS**: grant BPF access (`sudo chgrp access_bpf /dev/bpf*`, add your user to
  the `access_bpf` group, log out and back in) or run with `sudo`.
- **Windows**: install Npcap in WinPcap API-compatible mode and run as Administrator.
- **Linux**: run as root or grant `CAP_NET_RAW`/`CAP_NET_ADMIN` to the Java runtime.

When the backend is unusable, a raw scan fails with exit code 3 and the exact
remediation. NPS never downgrades it silently. A fallback is only used when it is
explicitly requested:

```bash
nps scan --target 192.168.1.10 --scan-type syn --fallback tcp-connect
```

NPS then prints the reason, and the scan metadata, `nps history` and every report
keep the requested and actual techniques separate
(`syn -> tcp-connect (fallback)`). Connect results are never labelled as SYN,
FIN, NULL or XMAS results. The manual live-packet procedure is in
[docs/RAW_VERIFICATION.md](docs/RAW_VERIFICATION.md).

## Performance and reliability

- `--threads <n>` — worker pool size (default 100)
- `--rate <n>` — probes per second, `0` for unlimited (default 500)
- `--timeout <ms>` — per-probe timeout (default 1000)
- `--read-timeout <ms>` — service detection read timeout (default 2000)
- `--retries <n>` — retries for failed probes (default 1)
- `--max-duration <seconds>` — overall scan deadline; `0` (default) means no deadline

Live progress is one refreshed line: percentage, completed/planned probes, open,
closed and uncertain ports, measured probe rate, elapsed time from a monotonic
clock and an estimated remaining time. The ETA is `--` whenever the measured rate
is too unstable to estimate, and a rendering failure never stops the scan. Progress
is suppressed when stdout is not a terminal, and `--color never` removes styling.

### Probe budget for large scans

The maximum number of probes is `target count × port count`. Every scan prints its
planned probe total before it starts. The default budget is 500,000 probes
(`max-probes` in the configuration). A plan above the budget is **refused with an
error**, never silently truncated; an authorised large scan must pass
`--allow-large-scan`, and NPS then prints the deliberate override in the scan
output. `--max-probes <n>` raises the budget for one run.

```bash
# 65,536 targets x 1,000 ports = 65,536,000 probes: refused without the override
nps scan --target 10.0.0.0/16 --top-ports 1000 --allow-large-scan --max-probes 70000000
```

Press `Ctrl+C` once to stop gracefully; NPS marks the scan interrupted and keeps
every stored result. `nps resume --scan-id <id>` continues from the last unfinished
work item without duplicating results. A second `Ctrl+C` exits immediately.

Only one scan runs per process: a second concurrent scan is refused instead of
sharing the result buffer. A scan is only marked complete after its results were
durably flushed; a persistence failure stops the scan and records it as failed.

## Host discovery modes and multicast discovery

`--discover` performs host discovery only. TCP/ICMP discovery needs no privileges.
ARP discovery is selected with `config --set discovery=arp` and uses the raw backend,
so it needs libpcap/Npcap and capture rights.

Multicast discovery is a separate operation from UDP port probing:

```bash
nps scan --discover --multicast mdns   # 224.0.0.251:5353 (and ff02::fb where available)
nps scan --discover --multicast ssdp   # 239.255.255.250:1900
```

- mDNS sends a DNS wire-format PTR query for `_services._dns-sd._udp.local` with
  hop limit 255 (RFC 6762).
- SSDP sends a real multicast `M-SEARCH` with `MAN: "ssdp:discover"` and `MX: 1`,
  TTL 4.
- Replies are accepted only from the protocol's source port with the expected
  message shape, duplicates are collapsed and the receive window is bounded.
- No reply is inconclusive, not proof that no service exists.

Unicast UDP probes (`--scan-type udp`) never multicast and are unaffected.

## Comparing scans

`nps compare --first <id> --second <id>` is coverage-aware. A port that one scan
did not examine is **not** reported as closed:

| Category | Meaning |
| --- | --- |
| Newly open | Both scans examined the port and it became open. |
| No longer open | Both scans examined the port and it is no longer open. |
| Other state change | Both examined it and changed between closed/filtered/error. |
| Newly observed | Only the second scan examined it (state shown as found). |
| No longer observed | Only the first scan examined it; never treated as closed. |
| Not comparable | Different scan techniques gave inconclusive states. |
| Comparison notes/errors | Partial scans, different protocols/techniques or target coverage gaps. |

Scans with different protocols are not diffed at all; different techniques only
compare open/closed directly; interrupted or cancelled scans are flagged so a
partial result can never look identical. `identical` is false whenever any
comparison note or error exists.

## Service detection

`--service-detection` identifies services from port presets, banner text and active
read-only protocol probes (HTTP HEAD, TLS handshake, MySQL/PostgreSQL/Redis/Docker/
Elasticsearch/memcached/RDP/DNS fingerprints) and reports a product and version when
the evidence supports one. `--banner-grab` records the raw banner of open TCP ports.
Detection never guesses a product it cannot evidence: an unrecognised banner is stored
as evidence and the service is left unnamed.

## TLS inspection limitations

Certificate inspection uses a permissive trust manager on a dedicated probe
connection. That connection bypasses default trust validation, so it cannot establish
that a service is trusted. The handshake is timeout-bounded and response reads are
size-bounded, so a malformed TLS server cannot hang or exhaust the scanner:

- `certChainTrusted` is a separate PKIX validation against the JVM's default trust
  store, not a result of the inspection handshake, and it does **not** check
  revocation (`certRevocationChecked=false`): a trusted chain may still be revoked.
- `certSanPresent` states whether the certificate has subject alternative names; a
  missing SAN is reported, never guessed.
- `certHostnameMatch` is an explicit SAN/CN match against the scanned host.
- `certSelfSigned` requires the certificate signature to verify with its own public
  key; equal subject and issuer names alone are not accepted.
- Legacy protocol probing is blocked by JDK 21's disabled-algorithm policy and is
  reported as `blocked-by-jvm-policy`, never as "supported" or "absent".

JVM-wide security settings are never modified.

## UDP probe behavior

NPS sends read-only discovery queries: a DNS wire-format query, an NTP client
request, an SSDP `M-SEARCH` and a DNS wire-format mDNS PTR query for
`_services._dns-sd._udp.local`. Unknown ports get a single zero byte. NPS never
sends a RIP request (it would solicit a routing table), never authenticates and never
sends a destructive payload.

A datagram from the target port is `open`; ICMP port unreachable is `closed`; other
ICMP errors are `filtered`; silence is `open|filtered` at low confidence. Silence is
never treated as proof that a port is closed.

## Security findings and confidence

Every finding records its evidence category in its evidence text:

| Category | Meaning |
| --- | --- |
| `confirmed_service` | A protocol probe or banner identified the service. |
| `protocol_identified` | The protocol was identified, not the product. |
| `port_inferred` | Only the port number suggests the service. |
| `confirmed_weakness` | A configuration weakness was observed directly (cleartext protocol, expired/weak TLS). |
| `potential_exposure` | The port is reachable but the service is unverified. |

Every rule declares its transport: Telnet, FTP, SSH, RDP, SMB, Docker, Kubernetes,
VNC, LDAP, mail, MQTT, AMQP, Redis, Elasticsearch, the databases and the container
APIs are TCP-only; SNMP and NTP are UDP-only; DNS and memcached are checked on both.
A rule never fires because the *other* protocol's port is open (UDP 23 is not Telnet).

The three finding kinds are kept distinct:

- **Service exposure** — a reachable listener that deserves a review (evidence:
  port inference or confirmed identity).
- **Configuration weakness** — an observed fact such as clear-text HTTP, an expired
  certificate or a deprecated TLS protocol.
- **Confirmed vulnerability** — not claimed: NPS never exploits a service, so no
  finding is presented as a proven vulnerability and no CVE is invented.

A port assignment alone can never produce a HIGH-confidence finding: severity is
capped at MEDIUM, confidence is LOW and the title says "unconfirmed". A confirmed
service on a common port for a different product (for example HTTP on 3306) suppresses
the port-based claim entirely. Findings never invent CVE identifiers.

## Filtering

`--open-only`, `--state open,filtered`, `--service http,ssh`, `--host <text>` and
`--port-range <min-max>` filter results in both the console report and exports.

## Reporting and storage

`--format txt|csv|json|xml|grepable` and `--output <path>` write a report; the parent
directory must exist and existing files are only replaced with `--overwrite`. Without
`--output`, `txt` prints to the terminal and other formats go to the configured
output directory with unique generated names. The txt, json and xml reports include
reverse DNS names when they were resolved and the requested scan technique when it
differs from the one that ran; the documented CSV schema is unchanged.

Every scan is stored in SQLite. The schema is versioned by ordered, transactional
migrations (`schema_migrations` plus `PRAGMA user_version`): a 1.0.1 database is
upgraded in place, a database from a newer build is refused instead of modified, and
a failed migration is rolled back with scan history intact. Closing checkpoints the
WAL so the database file is complete on its own. The database and configuration are
created owner-only (`0700` directory, `0600` files) on macOS/Linux; on Windows they
inherit the per-user application directory ACL. Reports are written atomically and
also restricted to the owner.

Default location: `$HOME/.local/share/nps/nps.db` on Linux,
`~/Library/Application Support/NPS/nps.db` on macOS and `%APPDATA%\\NPS\\nps.db` on
Windows; override with `config --set database=<path>` or `NPS_HOME`. Stored scans can
be exported, filtered, compared, resumed and deleted.

Report safety: CSV cells that begin with `=`, `+`, `-`, `@`, tab or CR are prefixed
with an apostrophe so a spreadsheet cannot execute them as formulas. XML output is
generated with explicit escaping and never contains a DOCTYPE; `SecureXml` disables
DTD and external entity resolution for anything that parses an NPS report. Reports
are written to a temporary file, flushed, then moved into place.

## Configuration

```bash
nps config --set default-ports=1000
nps config --set threads=200
nps config --set database=/var/lib/nps/nps.db
```

Keys: `timeout`, `read-timeout`, `threads`, `retries`, `rate`, `default-ports`,
`default-scan-type`, `discovery`, `address-family`, `max-targets`, `max-probes`, `output-dir`,
`database`, `color`, `log-level`, `interface`, `dns-timeout`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Command completed. |
| `1` | Runtime failure (storage, I/O, interrupted by a second Ctrl+C). |
| `2` | Usage, target or configuration error. |
| `3` | Raw scanning unavailable: no libpcap/Npcap, no interface, insufficient privileges, IPv6 target or loopback interface. Use `--fallback tcp-connect` to continue explicitly. |

## Release packaging

```bash
./scripts/build.sh        # build + tests + shaded JAR
./scripts/package.sh      # versioned ZIP + SHA-256 (portable checksum tool)
./scripts/verify-dist.sh  # checksum, hygiene, extraction, rebuild, launcher
```

The ZIP contains sources, tests, `pom.xml`, README, LICENSE, CHANGELOG,
CONTRIBUTING, THIRD-PARTY-NOTICES, docs, scripts, examples, CI configuration, the
executable JAR, the CycloneDX SBOM (`sbom/bom.json`) and both launchers
(`bin/nps`, `bin/nps.cmd`). It never contains `target/`, `.git/`,
`.freebuff/`, `.nps-test/`, local databases, reports or temporary files. The archive
is extracted and rebuilt from the extracted source as part of verification.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `raw scanning is unavailable ... permission denied` | No capture rights | Run `nps doctor`, then follow its platform instructions |
| `raw scanning of IPv6 targets is not supported` | Raw IPv6 is not implemented | Use `--scan-type tcp-connect` for IPv6 |
| `raw scanning is not supported on the loopback interface` | Loopback has no Ethernet framing | Use `--scan-type tcp-connect` for `127.0.0.1` |
| `unknown IPv6 zone identifier` | The `%interface` does not exist | Use a real interface name or index |
| `target limit of N reached` | Expansion exceeded `--max-targets` | Narrow the range or raise `--max-targets` |
| `another scan (id N) is already running` | Two scans in one process | Wait for the running scan to finish |
| `database is locked` | Another process holds the database | Close the other NPS process |
| `DNS resolver is saturated` | More lookups than the bounded pool allows | Wait for the current targets to resolve, then retry |
| `raw scanning ... is unavailable` | No capture backend and no explicit fallback | Run `nps doctor`, then add `--fallback tcp-connect` if connect scanning is acceptable |

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — packages, data flow and design choices
- [docs/SCAN_TECHNIQUES.md](docs/SCAN_TECHNIQUES.md) — what each technique observes
- [docs/USAGE.md](docs/USAGE.md) — recipes for common tasks
- [docs/RAW_VERIFICATION.md](docs/RAW_VERIFICATION.md) — live raw/multicast procedure and automated harness
- [SECURITY.md](SECURITY.md) — security policy, privacy and local data handling
- [CHANGELOG.md](CHANGELOG.md) — release notes
- [CONTRIBUTING.md](CONTRIBUTING.md) — build, test and evidence rules

## Licence

MIT — see [LICENSE](LICENSE).


## Backup and restore

The database is a single SQLite file (plus `-wal`/`-shm` while it is open).
Copies are owner-only.

```bash
# Stop any running scan, then close NPS so the WAL is checkpointed.
cp -p "$HOME/.local/share/nps/nps.db" "$HOME/nps-backup-$(date +%F).db"
cp -p "$HOME/.local/share/nps/nps.db.sha256" "$HOME/nps-backup.sha256" 2>/dev/null || true

# Restore
cp -p "$HOME/nps-backup-YYYY-MM-DD.db" "$HOME/.local/share/nps/nps.db"
nps history            # verify the restored scans are readable
```

Do not copy a database while a scan is writing to it: stop the scan first, or use
`nps export` instead. The `-wal` file is part of the database until it is
checkpointed, which `Database.close()` does.

## Upgrade from 1.0.2

1. Back up the database as above.
2. Install the 1.0.6 JAR/launcher.
3. Run any read command (`nps history`). Opening the old database upgrades the
   schema in place with transactional migrations; scan history is preserved.
4. A database from a newer build is refused, not modified. Restore the backup and
   use the newer NPS instead.
5. The 1.0.2 database used the legacy `schema_version` table; 1.0.5 and 1.0.6 detect it,
   applies the ordered migrations and records them in `schema_migrations` and
   `PRAGMA user_version`.

## Dependency security

`mvn -B clean package` generates `target/bom.json` (CycloneDX 1.5), shipped as
`sbom/bom.json`. `THIRD-PARTY-NOTICES.md` lists licences. Advisories are checked
with OSV-Scanner against the Maven dependency set; the report is retained under
`reports/`. Release-blocking severities are HIGH and CRITICAL with a known fix;
anything else is documented, never silently suppressed. No dependency set is
vulnerability-free by definition.
