# Manual live raw packet verification

Raw packet scanning sends real Ethernet/IPv4/TCP segments on a privileged capture
interface. That cannot be exercised on a CI runner or an unprivileged terminal, so
NPS keeps it out of the automated suite and documents an explicit manual procedure.

**Do not report raw scanning as verified until every step below actually succeeded,
and only on networks you own or are authorised to test.**

## What this verifies

1. The capture handle opens and the interface uses Ethernet framing.
2. A SYN probe reaches a host you control and its SYN/ACK or RST is classified.
3. ACK, FIN, NULL and XMAS probes send the documented flag sets.
4. Live results match the flag byte asserted by `TcpProbeTest`.
5. ICMP errors are correlated with the correct probe.
6. Response correlation ignores frames from other hosts.

## Prerequisites

- A target host on the same Ethernet segment that you control, with a known open
  port (for example a local HTTP server on `192.0.2.10:8080`) and a known closed
  port.
- libpcap (macOS/Linux) or Npcap in WinPcap API-compatible mode (Windows).
- Capture privileges:
  - macOS: `sudo chgrp access_bpf /dev/bpf*`, add your user to `access_bpf`, log out
    and back in, or run with `sudo`.
  - Linux: run as root or grant `CAP_NET_RAW`/`CAP_NET_ADMIN`.
  - Windows: run the terminal as Administrator.

## Procedure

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
```

Record the exact commands, their output and the tcpdump capture. If any step cannot
run, report it as **not verified** rather than assumed.

## What is covered without privileges

`TcpProbeTest` builds the same frames `RawScanner` sends and asserts the flag byte,
ports, addresses, sequence number, header lengths and both checksums. That proves the
packet construction, not that live capture works on a particular host.
