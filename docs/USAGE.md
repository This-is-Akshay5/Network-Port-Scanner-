# Usage recipes

All examples assume the JAR is available as `nps` (for example
`alias nps='java -jar /path/to/NPS-Network-Port-Scanner-1.0.2.jar'`).

## Check the environment first

```bash
nps doctor
```

`doctor` prints the OS and architecture, the Java version, IPv4/IPv6 availability,
whether libpcap/Npcap is loadable, the capture privilege outcome and its
prerequisite, which interface would be used, native dependency status, the features
that are unavailable on this platform (raw IPv6, loopback raw scanning), the database
path and its writability, and the effective configuration. Run it before blaming a
scan.

## Inventory a subnet

```bash
nps scan --target 192.168.1.0/24 --discover
nps scan --target 192.168.1.0/24 --ports 22,80,443,445,3389 --service-detection
```

Discovery first keeps the second command short: only responsive hosts are scanned. Use
`--no-ping` if you suspect hosts are dropping probes.

## Scan a hostname across both address families

```bash
nps scan --target example.com --ports 80,443 --service-detection
nps scan --target example.com --ipv6 --ports 80,443
```

Without `--ipv4`/`--ipv6` all resolved addresses are scanned. IPv6 literal targets are
scanned directly without DNS.

## Add reverse DNS names (opt-in)

```bash
nps scan --target 10.0.0.10,10.0.0.11 --ports 22,80 --reverse-dns
```

Each target is looked up once through the bounded DNS pool. The original hostname
and address stay intact; the PTR name is only added presentation data and appears in
the summary and in txt/json/xml reports. A missing record, a timeout or a saturated
pool leaves the target unchanged and never fails the scan. Reverse DNS is off by
default because it adds latency.

DNS lookups are bounded: a fixed worker pool with a bounded queue, one timeout per
lookup and an explicit saturation error. Set the timeout with
`nps config --set dns-timeout=3000`; `scan` does not accept `--dns-timeout`.

## Save a repeatable baseline

```bash
nps scan --target 10.0.0.10 --ports 1-1024 --format json --output reports/baseline.json
nps history
```

Everything is also stored in SQLite, so `nps export --scan-id <id>` can reproduce a report
later even if the file was deleted.

## Resume an interrupted scan

`Ctrl+C` once stops a scan gracefully and marks it interrupted.

```bash
nps history
nps resume --scan-id 4
```

Resume reads the stored work list, skips probes that already have a result, and continues
with the same technique, timeout and rate. Running resume twice is safe: the unique
constraint on (scan, address, port, protocol) prevents duplicate rows.

## Compare two scans

```bash
nps compare --first 1 --second 4
```

The comparison lists ports that opened, closed, changed state or changed service between
the two scans, together with the direction of the change. This is how a baseline turns
into a regression check after a deployment.

## Narrow a large report

```bash
nps export --scan-id 4 --format csv --output reports/web.csv --service http,https
nps export --scan-id 4 --format txt --open-only --severity high
```

Filters apply identically to the console summary and every export format. `--severity`
filters findings, not ports.

## Report formats

| Format | Use |
| --- | --- |
| `txt` | Human-readable report; prints to the terminal when `--output` is omitted. |
| `csv` | Spreadsheet import; one row per result. |
| `json` | Automation; includes scan metadata, results, services and findings. |
| `xml` | Integration with XML-based tooling. |
| `grepable` | One line per open port, for shell pipelines. |

Existing files are never replaced unless `--overwrite` is given.

## UDP and raw scans

```bash
nps scan --target 192.168.1.10 --ports 53,123,161 --scan-type udp --retries 2 --timeout 2000
sudo nps scan --target 192.168.1.10 --ports 1-1024 --scan-type syn --interface eth0
```

UDP results of `open|filtered` are honest: no reply is not the same as a closed port. Raw
scans need libpcap/Npcap and capture rights; without them NPS exits with code 3 and tells
you what is missing.

## Tune speed

```bash
nps scan --target 10.0.0.0/24 --ports 1-1000 --threads 200 --rate 2000 --timeout 500
```

`--rate 0` removes the limiter. On a local network a short timeout with more threads is
usually faster than a long timeout with few threads; on a WAN the opposite is true.

## Configuration

```bash
nps config
nps config --set threads=200
nps config --set default-ports=1000
nps config --set output-dir=/home/me/reports
nps config --set color=never
```

Settings persist in the NPS home directory and are overridden by command-line flags.
`NPS_HOME` relocates that directory, which is handy for portable installs and tests.

## Delete old data

```bash
nps history
nps delete --scan-id 2 --yes
```

`delete` removes the scan, its results and its findings in one transaction. It asks for
`--yes` so a mistyped id cannot destroy data.

## Raw scans and their prerequisites

```bash
nps doctor                          # reports whether raw capture really works
sudo nps scan --target 192.168.1.10 --ports 1-1024 --scan-type syn --interface eth0
```

Raw scanning is IPv4 + Ethernet only. Loopback interfaces and IPv6 targets are
rejected before any probe is sent (`--scan-type syn` on an IPv6 target exits with
code 3 and the exact reason). The backend never downgrades silently: a missing
libpcap/Npcap or capture privilege fails with platform-specific steps unless the
fallback is explicit.

```bash
nps scan --target 192.168.1.10 --ports 1-1024 --scan-type syn --fallback tcp-connect
```

With `--fallback tcp-connect` NPS prints the reason and continues with TCP connect.
`nps history` and every report show `syn -> tcp-connect (fallback)`; the requested
and actual techniques stay separate and connect results are never labelled as SYN
results. Any other fallback value is a usage error.

| Technique | Flags sent | Reply interpretation |
| --- | --- | --- |
| `syn` | SYN | SYN/ACK open, RST closed, silence filtered |
| `ack` | ACK | RST unfiltered, silence filtered (never open) |
| `fin` | FIN | RST closed, silence open\|filtered |
| `null` | none | RST closed, silence open\|filtered |
| `xmas` | FIN+PSH+URG | RST closed, silence open\|filtered |

## Link-local IPv6 targets

```bash
nps scan --target 'fe80::1%en0' --ports 22,80 --service-detection
```

The `%en0` zone is preserved: it is resolved to the interface index and used to
bind the connection. An unknown zone is an error, never silently dropped. IPv6 CIDR
blocks reject zone identifiers (`fe80::%en0/64` is invalid).

## UDP probes

```bash
nps scan --target 192.168.1.10 --ports 53,123,1900,5353 --scan-type udp --retries 2
```

NPS sends a protocol-specific read-only query: a DNS wire-format query, an NTP
client request, an SSDP `M-SEARCH` and a DNS wire-format mDNS PTR query for
`_services._dns-sd._udp.local`. Unknown ports get a single zero byte. A RIP table
request is never sent. A response from the target port is `open`; silence is
`open|filtered` at low confidence, never `closed`.

## Compare two scans

```bash
nps compare --first 3 --second 4
```

A port that one scan did not examine is reported as newly observed or no longer
observed, never as closed. Different protocols are reported as not comparable;
`tcp-connect` and `syn` states are interchangeable; `ack`/`fin`/`null`/`xmas`
never are, even when equal. OPEN vs FILTERED is not a definitive state change.
Differences in address family, discovery, timeouts, retries, interface or
service-detection options are printed as configuration notes; port states stay
comparable. Interrupted/cancelled scans are flagged. `identical` is only reported
when both scans fully agree, with no notes and no errors.

## Multicast discovery

```bash
nps scan --discover --multicast mdns
nps scan --discover --multicast ssdp --interface en0 --timeout 3000
```

This is real multicast discovery, separate from `--scan-type udp`. Unicast UDP
scanning does not join any group.

Each multicast command has its own bounded operation budget, separate from a
scan's probe budget: one query per joined group, at most 4096 accepted replies,
at most 8 MiB of accepted reply bytes and one overall command deadline. The
output prints the planned maximum and the operations actually acquired:

```
Network operations: 3 acquired, 4098 planned maximum
Requests: 2 sent, 4096 reply bound
```

A reply dropped by the count or size bound is counted and printed as a note,
never silently discarded. `--max-duration` applies to multicast discovery
exactly as it does to a scan.

## Large scans and the probe budget

```bash
nps scan --target 10.0.0.0/20 --top-ports 1000
# planned port checks: 4096000; maximum transport attempts: 4096000;
# maximum service detections: 4096000; maximum TLS inspections: 12288000;
# maximum network operations: 20480000 (tcp-connect)
# error: planned probes 4096000 exceed the probe budget of 500000 ...

nps scan --target 10.0.0.0/20 --top-ports 1000 --allow-large-scan --max-probes 20000000
```

The plan is printed before execution and is never truncated. The port-check
budget (`--max-probes`) is separate from the derived network-operation ceiling
(5,000,000 by default); both need the explicit `--allow-large-scan` override.
`--max-duration <s>` stops scheduling, closes active sockets, prevents new
service detection and records the scan as partial/cancelled, never complete. The
elapsed time is reported. Blocking operations are bounded by their socket
timeouts, so a small overshoot of the deadline is possible and is documented.

The same option applies to `--discover` only scans, `--multicast` discovery and
`resume --scan-id <id>`; it is rejected with a usage error when negative or
longer than 7 days. The deadline timer is created before any command mode runs
and is shut down on database-open failure, initialization failure, scan failure,
export failure and normal completion.

## Use it from scripts

```bash
nps scan --target "$HOST" --top-ports 1000 --open-only --color never --log-level off \
    --format json --output "reports/$HOST.json" || exit $?
```

Exit codes are stable: `0` success, `2` usage or input error, `1` runtime failure,
`3` raw scanning unavailable. `--color never` keeps piped output free of escape codes.

## Runtime safety

Cancellation and the overall deadline close every registered TCP, UDP, TLS and
multicast socket. The scanner never starts a new connect, retry, service probe,
TLS handshake or multicast group after the control is terminal. A socket closed
by cancellation or expiry is reported as an error/cancelled probe, not as a
filtered remote host.

The runtime network-operation budget is enforced when an operation starts:
concurrent workers cannot exceed the planned maximum, denied operations are
counted, and the summary prints both the planned maximum and the operations
actually acquired. It is a limit, not a promise that every operation is
measurable exactly (some blocking read time is bounded by socket timeouts).

`nps resume` keeps the same terminal-state rules: a resumed scan still records
`CANCELLED` for user cancellation, `PARTIAL` for a deadline, `INTERRUPTED` for
shutdown and `FAILED` for a persistence failure. A lease closed without any
finish is recorded `FAILED`, never left `RUNNING`.
