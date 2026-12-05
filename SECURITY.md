# Security policy, privacy and local data handling

## Reporting a vulnerability

Do not open a public issue for a security defect. Report it privately to the
maintainer of this repository with: the NPS version (`nps --version`), the platform,
the exact command, and the smallest reproduction you can share. Please avoid sending
real customer scan data.

## What NPS does and does not do

- NPS performs read-only reachability probing. It never authenticates, exploits,
  brute-forces, uploads files or changes a target.
- Security findings are evidence-based observations, not proof of a vulnerability.
  No CVE is invented and no finding is presented as an exploited condition.
- Scan only systems you own or are authorised to test. You are responsible for the
  legal and contractual scope of every scan.

## Privileges

| Operation | Privileges |
| --- | --- |
| TCP connect scan, UDP scan, service detection, TLS inspection, reporting | None |
| Host discovery (ICMP/TCP) | None |
| ARP host discovery, raw TCP scans (SYN/ACK/FIN/NULL/XMAS) | libpcap/Npcap plus capture rights (root on Linux, Administrator on Windows, BPF access on macOS) |
| Multicast discovery | None (requires a multicast-capable interface) |

Raw scanning never silently downgrades to TCP connect. When the backend or the
privileges are missing, NPS exits with code 3 and the exact remediation.

## Local data

The database stores network inventory: target addresses, hostnames, open ports,
service banners and findings. Banners can contain sensitive text such as internal
hostnames or software versions.

- The data directory is created `0700` and the database, WAL, SHM and configuration
  files are `0600` on macOS/Linux. On Windows they inherit the ACL of the per-user
  `%APPDATA%` directory; other users on the same machine are not granted access by
  NPS, but NPS cannot enforce an ACL on a file system that does not support one.
- Configuration writes refuse to follow a symbolic link.
- Reports are written atomically with owner-only permissions where supported.
- NPS does not send scan data anywhere. There is no telemetry, no update check and
  no cloud integration.
- Banners are stored because they are the evidence for service detection. Use
  `nps delete --scan-id <id> --yes` to remove a scan and its results, and delete the
  database file to remove all local history.
- Logs are written to stderr at `warn` by default and do not include banner contents.

## Security evidence classes

Findings separate what was observed from what it might mean:

| Category | Meaning |
| --- | --- |
| `service_confirmed` | A protocol probe identified the service (no security claim). |
| `service_exposure_confirmed` | The identified service is reachable. Exposure, not a vulnerability. |
| `cleartext_transport_confirmed` | The peer answered in clear text (for example HTTP). |
| `authentication_required_confirmed` | A read-only probe received an authentication challenge (HTTP 401, Redis `-NOAUTH`). |
| `authentication_absent_confirmed` | A successful read-only request without a credential, for that endpoint only. |
| `configuration_weakness_confirmed` | A weakness observed directly (expired certificate, weak TLS). |
| `potential_exposure` | The port is reachable but the service is unverified. |
| `port_only_inference` | Only the port number suggests the service; capped at MEDIUM and LOW confidence. |

A banner or service name never proves every configuration property. NPS never
claims that authentication is absent from identification alone, never assigns
CRITICAL solely because a service was identified, and never attempts credentials,
bypasses authentication or exploits a service. LOCATION URLs in SSDP replies are
validated as untrusted text and never fetched.

## Terminal output

Service banners, versions, evidence, discovery replies, warnings and target names
are untrusted. `cli.TerminalText` removes C0/C1 controls, ANSI CSI/OSC sequences,
BEL/backspace, bidi controls and bounds the displayed length before any remote
string reaches the terminal. NPS's own styling is applied afterwards. Malicious
banners are covered by tests for both interactive and non-interactive output.

## TLS inspection

Service detection opens a dedicated TLS connection with a permissive trust manager so
that expired, self-signed and mismatched certificates can be examined. That
connection proves nothing about trust:

- `certChainTrusted` is a separate PKIX validation against the JVM trust store and
  does **not** check revocation (`certRevocationChecked=false`).
- `certHostnameMatch` is computed from the certificate SAN/CN, not from the
  handshake, because the inspection handshake does not verify the hostname.
- `certSelfSigned` requires a verified self-signature, not just equal names.

The permissive trust manager is confined to the inspection socket; ordinary
application traffic and the rest of the JVM configuration are untouched. Legacy
protocol probes never modify JVM-wide security settings, and a probe blocked by JDK
policy is reported as `blocked-by-jvm-policy`.

## Dependency and supply-chain posture

- Dependencies are pinned in `pom.xml`, audited against published advisories and
  tracked by Dependabot (`.github/dependabot.yml`).
- A CycloneDX SBOM is generated on every package (`target/bom.json`, shipped as
  `sbom/bom.json`).
- `THIRD-PARTY-NOTICES.md` lists bundled components and their licences.
- The release ZIP is produced from an explicit file list; build outputs, local
  databases, reports and secrets are never included, and `scripts/verify-dist.sh`
  fails if forbidden paths appear.

No software is vulnerability-free. This document records what was reviewed and
which versions are shipped; it is not a guarantee.
## CSV and XML output

CSV cells that begin with `=`, `+`, `-` or `@` after leading whitespace/control
characters are prefixed with an apostrophe; genuine negative numbers are left
numeric. XML is generated with explicit escaping and never contains a DOCTYPE.
`SecureXml` disables DTDs and external entities for any NPS report a consumer
parses. Reports are written atomically with owner-only permissions where supported.
