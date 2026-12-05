# Scan techniques

Each technique sends a different probe and reads a different signal. NPS records the
signal as a `PortState` with a `Confidence` and a short piece of human-readable
evidence, and never upgrades a weak signal into a stronger claim than the protocol
supports.

## TCP connect (`--scan-type tcp-connect`)

Completes the normal three-way handshake with the operating system socket API.

| Observation | State | Confidence |
| --- | --- | --- |
| Connect succeeds | open | high |
| Connection refused (RST) | closed | high |
| Timeout, no route, unreachable | filtered | medium |

No privileges are required and it works through NAT and proxies. The cost is that the
target's application log records a real connection.

## UDP (`--scan-type udp`)

Sends a protocol-appropriate, read-only payload and waits for a reply. The payloads
are: a DNS wire-format query (port 53), an NTP client request (123), an SSDP
`M-SEARCH` (1900) and a DNS wire-format mDNS PTR query for
`_services._dns-sd._udp.local` (5353). Every other port receives a single zero byte.
A RIP request is never sent, because it solicits a routing table.

| Observation | State | Confidence |
| --- | --- | --- |
| A datagram is received from the target port | open | medium |
| ICMP port unreachable | closed | high |
| Any other ICMP error | filtered | medium |
| No reply | open\|filtered | low |

Silence is never treated as proof that a port is closed: the datagram may have been
dropped, the service may not answer that particular payload, or the port may be closed
with ICMP suppressed. UDP scanning is therefore inherently slower and less certain
than TCP; use `--retries` and a longer `--timeout` on lossy paths.

## Raw TCP (`syn`, `ack`, `fin`, `null`, `xmas`)

Raw techniques craft Ethernet/IPv4/TCP packets with `scanner.raw.TcpProbe` and read
replies from a live capture handle. They need libpcap/Npcap, a capture interface and
capture privileges; `nps doctor` reports whether those are present.

| Technique | Flags sent | Reply | Interpretation |
| --- | --- | --- | --- |
| `syn` | SYN | SYN/ACK | open (high confidence) |
| | | RST | closed (high confidence) |
| | | nothing | filtered (medium confidence) |
| `ack` | ACK | RST | unfiltered (a stateful firewall lets it through) |
| | | nothing | filtered |
| `fin` | FIN | RST | closed |
| | | nothing | open\|filtered |
| `null` | no flags | RST | closed |
| | | nothing | open\|filtered |
| `xmas` | FIN+PSH+URG | RST | closed |
| | | nothing | open\|filtered |

The flag sets are explicit and unit-tested from the built packet's flag byte, so an
XMAS probe cannot silently become a FIN probe.

`ack` never identifies a listener; it only maps firewall behaviour. `fin`, `null` and
`xmas` exploit RFC 793 behaviour on some stacks and are unreliable against modern
systems; their silence is not proof of an open port. NPS labels those results with the
technique that produced them and marks the scan's limitations accordingly.

### Raw limitations

- **IPv4 only.** Raw IPv6 needs Neighbor Discovery next-hop resolution, IPv6
  pseudo-header checksums and extension-header handling. That is not implemented, so
  the CLI rejects an IPv6 target with a raw technique before any probe is sent
  (exit code 3) and points at `--scan-type tcp-connect`.
- **Not on loopback.** Loopback interfaces use `DLT_NULL`, not Ethernet framing, so
  `127.0.0.1` and `::1` are rejected for raw techniques.
- **Ethernet link layer only.** Interfaces with another link type are rejected with
  the link type in the message.

### Explicit fallback

NPS never switches raw to connect by itself. `--fallback tcp-connect` continues a
raw request with TCP connect when the backend is unusable. The scan stores and
reports the requested technique and the actual technique separately
(`syn -> tcp-connect (fallback)`), so connect results are never presented as SYN,
ACK, FIN, NULL or XMAS results; the state meanings in the tables above still only
apply to the technique that produced them.

### Response correlation

Replies are matched by destination port, source address and the captured TCP
acknowledgement/flag combination. ICMP errors are correlated only when their quoted
datagram is the probe: same quoted destination address and quoted source port. Frames
from other hosts, truncated frames and unrelated protocols are ignored.

## Multicast discovery

Multicast discovery is not a port scan and is not implemented with unicast UDP
probes. `nps scan --discover --multicast mdns|ssdp` sends one query and collects
replies from every listener on the link:

| Protocol | Destination | Payload | TTL/hop limit |
| --- | --- | --- | --- |
| mDNS | 224.0.0.251:5353 and ff02::fb:5353 (when the interface has IPv6) | DNS wire-format PTR query for `_services._dns-sd._udp.local` | 255 |
| SSDP | 239.255.255.250:1900 | `M-SEARCH * HTTP/1.1` with `MAN: "ssdp:discover"`, `MX: 1` | 4 |

A reply is accepted only when it comes from the protocol's port with a plausible
message (mDNS: QR bit set and at least one answer; SSDP: `HTTP/1.1` status line),
the source is unicast, and it has not already been seen. The receive window is the
`--timeout` value (capped at 10 seconds), the socket is closed afterwards and no
reply is inconclusive rather than proof that no service exists. Group membership is
left on completion. A missing or non-multicast interface is a capability error, not
a silent switch to unicast.

Unicast UDP scanning (`--scan-type udp`) is unchanged: conservative per-port probes
to one address.

## Host discovery

| Mode | Probe | Notes |
| --- | --- | --- |
| `ping` (default) | ICMP echo, then TCP probes to common ports | ARP is used on the local segment; ICMP may be filtered |
| `tcp` | TCP connect to ports 80, 443, 22, 445, 3389, 8080, 53 | A refusal still proves the host is up |
| `arp` | ARP requests | Local segment only; falls back to TCP elsewhere |
| `none` | no discovery | `--no-ping`; every target is scanned |

Discovery can only prove reachability, never the absence of a host. A host that drops
all probes looks down; use `--no-ping` when you have reason to scan it anyway.

## Service detection

`--service-detection` combines three sources of evidence, strongest first:

1. **Active probes** — an HTTP HEAD request, a TLS handshake, a MySQL handshake read,
   a PostgreSQL SSLRequest, a Redis PING, a Docker `GET /version`, an Elasticsearch
   `GET /`, a memcached `stats` or an RDP negotiation request. The reply parser
   extracts product and version (for example `nginx 1.25.3`, `OpenSSH 9.6`).
2. **Banners** — text volunteered on connect (`--banner-grab` also stores it verbatim).
3. **Port presets** — well-known ports suggest a service, but only at low confidence.

A product is only reported when a parser recognised it. Unknown banners are stored as
evidence and the service is left unnamed rather than guessed. An ephemeral port that
completes a TLS handshake is reported as `https` when an HTTP response follows, and
as `tls` when it does not.

## TLS inspection

The inspection handshake uses a permissive trust manager so expired, self-signed and
mismatched certificates can still be parsed. That connection does **not** validate
trust, so trust is computed separately:

| Field | Meaning |
| --- | --- |
| `tlsVersion`, `tlsCipher` | Negotiated protocol and cipher suite |
| `certSubject`, `certIssuer` | Certificate principals |
| `certNotBefore`, `certNotAfter` | Validity bounds |
| `certExpired`, `certNotYetValid` | Validity comparison with the current time |
| `certValidityDays` | Lifetime in days |
| `certSelfSigned` | `true` only when issuer equals subject **and** the signature verifies with the certificate's own public key; otherwise `false` or `unknown` |
| `certChainTrusted` | Separate PKIX validation against the local default trust store |
| `certHostnameMatch` | Explicit SAN/CN match against the scanned host |
| `tlsInspectionNote` | States that the inspection connection bypasses trust validation |
| `tlsDeprecatedProtocols` | Legacy protocols the peer accepted, or `blocked-by-jvm-policy` / `none` |

Legacy protocol probing is bounded by JDK 21's disabled-algorithm policy. A probe
blocked by that policy is reported as `blocked-by-jvm-policy`, never as "supported"
or "not supported". JVM-wide security settings are not modified.

## Security analysis

Findings are derived only from observed scan evidence. No CVE identifiers are invented
and nothing is exploited. Each finding records an evidence category:

| Category | Meaning |
| --- | --- |
| `confirmed_service` | A protocol probe or banner identified the service. |
| `protocol_identified` | The protocol was identified, not the product. |
| `port_inferred` | Only the port number suggests the service. |
| `confirmed_weakness` | A configuration weakness was observed directly. |
| `potential_exposure` | The port is reachable but the service is unverified. |

Rules: Telnet, FTP, HTTP cleartext, SSH, RDP, SMB, Docker, Kubernetes, SNMP, VNC,
LDAP, POP3/IMAP, SMTP, MQTT, AMQP, memcached, Elasticsearch, CouchDB/Cassandra,
MySQL, PostgreSQL, MSSQL, Oracle, MongoDB, plus TLS expiry, self-signed, hostname
mismatch, untrusted chain and deprecated protocols.

A confirmed service on a port associated with another product suppresses the
port-based claim: HTTP on 3306 is reported as cleartext HTTP, never as a confirmed
database. A port-only label caps severity at MEDIUM and confidence at LOW.


## Security evidence classes

Banner/service identification is evidence of a service, not of its security
configuration. Findings use these classes:

| Class | Evidence |
| --- | --- |
| `service_confirmed` | a protocol probe identified the service |
| `service_exposure_confirmed` | the identified service is reachable |
| `cleartext_transport_confirmed` | the peer answered in clear text |
| `authentication_required_confirmed` | read-only probe received 401 or `-NOAUTH` |
| `authentication_absent_confirmed` | a read-only request succeeded without a credential (that endpoint only) |
| `configuration_weakness_confirmed` | expired certificate or accepted weak TLS version |
| `potential_exposure` | an open port whose service is unknown |
| `port_only_inference` | port-number inference; capped at MEDIUM/LOW |

NPS never claims absent authentication from a banner, never attempts credentials
or exploits, and never assigns CRITICAL for identification alone.
