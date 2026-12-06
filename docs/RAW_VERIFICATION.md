# Live raw packet, multicast and loopback verification

Raw packet scanning sends real Ethernet/IPv4/TCP segments on a privileged capture
interface. mDNS and SSDP discovery need a multicast-capable link. Neither can be
exercised on an unprivileged terminal or on every CI runner, so NPS keeps both out
of the default automated suite and documents two explicit procedures: an automated
Linux harness and a manual one.

**Do not report raw scanning or live multicast as verified until the steps below
actually succeeded, and only on networks you own or are authorised to test.**

## Current status

| Capability | Status | Evidence |
| --- | --- | --- |
| Raw packet construction | Verified | `TcpProbeTest`, `RawPacketTest` |
| Raw live send/receive (IPv4) | **PASS in Linux CI run `47609029775`**: SYN → open/closed/filtered, ACK → unfiltered/unfiltered/filtered, FIN → open\|filtered/closed, NULL → closed, XMAS → closed. **BLOCKED on the macOS build host** — BPF access denied (`/dev/bpf0`) | `.github/workflows/raw-live.yml` job `live-netns`, artifact `live-netns-log` |
| Raw IPv6 scanning | **UNSUPPORTED by this backend** (NDP next-hop resolution and IPv6 pseudo-header checksums are not implemented) | rejected before scanning with the accurate message and exit 3; `nps doctor` |
| Raw loopback scanning | **UNSUPPORTED by this backend** (loopback does not use Ethernet framing; `DLT_NULL`) | rejected before scanning with the accurate message and exit 3; `nps doctor` |
| Live mDNS/SSDP discovery | **PASS in Linux CI run `47609029775`**: a real mDNS PTR query and a real SSDP M-SEARCH got real responses from the target namespace; **BLOCKED on the macOS build host** — `No route to host` from the real multicast join | mDNS and SSDP responder logs in the same artifact |
| Interactive menu | Automated tests PASS **and** a real terminal session PASS | `InteractiveMenuTest` + manual run below |

A blocked capability is reported as **BLOCKED — NOT VERIFIED**, never as a pass.

A real hang found during live verification was fixed at its source: the pcap
read timeout is not honoured for an idle live veth capture on Linux
(`pcap_next_ex` blocked forever). The capture handle is now non-blocking and
`RawScanner.nextPacket` enforces every deadline with bounded polling; the live
run's thread dump is what located it.

## Automated Linux harness

`scripts/integration-live.sh` builds an isolated topology and runs the scanner's
real code paths against real servers:

- two network namespaces (`nps-live-probe`, `nps-live-target`) joined by a veth
  link (`10.211.55.1/24` ↔ `10.211.55.2/24`);
- target port `8000`: listening TCP service (`python3 -m http.server`) → open;
- target port `8001`: no listener → the kernel answers RST → closed;
- target port `8002`: `iptables -A INPUT -p tcp --dport 8002 -j DROP` → filtered;
- target port `9999`: UDP echo → open; port `9998`: no listener → closed;
- real mDNS responder (`224.0.0.251:5353`, DNS wire format) and real SSDP
  responder (`239.255.255.250:1900`, M-SEARCH/HTTP) in the target namespace.

It then runs the scanner's own binary:

```bash
# Preconditions: Linux, root (CAP_NET_ADMIN + CAP_NET_RAW), iproute2,
# iptables, python3, ping, libpcap, and the shaded JAR.
mvn -B -DskipTests package
sudo ./scripts/integration-live.sh
```

Expected classification for each live technique:

| Technique | 8000 | 8001 | 8002 |
| --- | --- | --- | --- |
| `syn` | open | closed | filtered |
| `ack` | unfiltered | unfiltered | filtered |
| `fin` | open\|filtered | closed | (not asserted; silence is inconclusive) |
| `null` | — | closed | — |
| `xmas` | — | closed | — |
| `udp` (9999/9998) | open | closed | — |

The script exits `0` when every live check passed, `77` when a prerequisite or
capability is **BLOCKED** (the reason is printed), and `1` when a live check
failed. The JSON report of every scan is kept and matched against those expected
states; a missing row is a failure, not a timeout excuse. Every command runs
under a 60s SIGQUIT bound, so a hang fails with a JVM thread dump instead of
looking like an infrastructure timeout. The last verified run (`47609029775` on
Ubuntu 24.04) passed all checks; each scan's output is uploaded in the
`live-netns-log` artifact.

The manual, privileged job `live-netns` in `.github/workflows/raw-live.yml` runs
the same script on `ubuntu-24.04`. It is opt-in and never part of the required CI
signal. A BLOCKED precondition fails that job on purpose.

## Manual procedure

### Prerequisites

- A target host on the same Ethernet segment that you control, with a known open
  port (for example a local HTTP server on `192.0.2.10:8080`), a known closed
  port and, ideally, a firewalled port.
- libpcap (macOS/Linux) or Npcap in WinPcap API-compatible mode (Windows).
- Capture privileges:
  - macOS: `sudo chgrp access_bpf /dev/bpf*`, add your user to the `access_bpf`
    group, log out and back in, or run with `sudo`.
  - Linux: run as root or grant `CAP_NET_RAW`/`CAP_NET_ADMIN`.
  - Windows: run the terminal as Administrator.

### Raw scans

```bash
# 1. Confirm the backend really is usable.
nps doctor
#    Expect: Raw packet backend / Status: available / Target interface: <iface>

# 2. Capture the frames NPS sends (optional but recommended).
sudo tcpdump -i <iface> -nn -e -s0 'tcp or icmp'

# 3. SYN: expect SYN/ACK for the open port and RST for the closed port.
sudo nps scan --target <target> --ports <open>,<closed> --scan-type syn \
    --interface <iface> --no-ping --color never

# 4. ACK: the open port is unfiltered only; NPS must not report "open".
sudo nps scan --target <target> --ports <open> --scan-type ack \
    --interface <iface> --no-ping --color never

# 5. FIN, NULL and XMAS: in tcpdump the flag byte must be 0x01, 0x00 and 0x29.
sudo nps scan --target <target> --ports <open> --scan-type fin \
    --interface <iface> --no-ping --color never
sudo nps scan --target <target> --ports <open> --scan-type null \
    --interface <iface> --no-ping --color never
sudo nps scan --target <target> --ports <open> --scan-type xmas \
    --interface <iface> --no-ping --color never

# 6. Confirm the limitation message for a raw IPv6 target (exit code 3).
nps scan --target 2001:db8::1 --ports 80 --scan-type syn; echo "exit=$?"

# 7. Confirm the loopback limitation and the supported alternative.
nps scan --target 127.0.0.1 --ports 1 --scan-type syn; echo "exit=$?"
nps scan --target 127.0.0.1 --ports 1 --scan-type tcp-connect
```

### Live multicast (mDNS and SSDP)

```bash
# The interface must be up, support multicast and have an address.
nps doctor   # Multicast discovery / Capability: available / Interfaces: <iface>

# Send a real mDNS PTR query for _services._dns-sd._udp.local.
nps scan --discover --multicast mdns --interface <iface> --timeout 5000

# Send a real SSDP M-SEARCH (MAN: "ssdp:discover", MX: 1).
nps scan --discover --multicast ssdp --interface <iface> --timeout 5000
```

Verify that each command prints at least one response (`Responses: N`, `N > 0`)
from a real service address. Without a multicast-enabled link, the command reports
the exact failing requirement; record that as **BLOCKED**, not as a pass.

### Interactive menu

```bash
# Automated: every selection, default, validation error, EOF, Ctrl+C and
# dispatcher failure is exercised deterministically by InteractiveMenuTest.
./scripts/run.sh   # no arguments starts the numbered menu
```

A real terminal session was run on this host (a JLine console, not simulated
streams) and covered: the full menu, an invalid selection (`unknown selection:
99` is reported and the menu returns), `8` history (rows show fallback
provenance), `12` mDNS (the real multicast join failed with `No route to host`,
the exact reason and exit code 3 were printed, and the menu returned) and `0`
exit (process exit code 0). A full walk of every entry in every terminal type
(Windows Terminal, a Linux TTY, `TERM=dumb`, a narrow window, Ctrl+C at each
prompt) is still required before claiming manual verification of all of them.

## Raw IPv6 and loopback

The Pcap4J Ethernet backend in this project implements IPv4 only. Raw IPv6 would
need ICMPv6 neighbour discovery for next-hop resolution, IPv6 extension-header
parsing and the pseudo-header TCP checksum; raw loopback would need `DLT_NULL`
framing and a different MAC/ARP path. Neither is implemented, so both are
**UNSUPPORTED ON THIS BACKEND**, rejected before any packet is sent, and reported
that way by `nps doctor`. TCP Connect (and UDP scanning for IPv6) remains the
supported alternative, and the error message says so without ever substituting it
silently.

## What is covered without privileges

`TcpProbeTest` builds the same frames `RawScanner` sends and asserts the flag byte,
ports, addresses, sequence number, header lengths and both checksums.
`RawClassifier` unit tests cover the technique/response matrix, including the
open|filtered and filtered|unknown states. `MulticastDiscoveryTest` covers the
mDNS/SSDP wire formats, bounded parsing, compression-loop rejection, deduplication
and protocol validation. `MulticastCapabilityTest` covers the interface capability
classification. That proves packet construction and validation, not that live
capture or live multicast works on a particular host.
