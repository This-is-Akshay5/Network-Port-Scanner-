# Contributing to NPS

Thanks for helping. NPS is a network scanner, so correctness and honest evidence
matter more than feature count.

## Ground rules

- **Never claim a result the code did not observe.** A port number is not a
  service identity and an open port is not a vulnerability. If a probe cannot
  verify something, label it unknown or lower the confidence.
- **No fabricated verification.** "Compiles" is not "works". Say which tests ran
  and on which platform, and mark anything you could not run.
- **No silent technique downgrade.** If raw packet capture is unavailable, fail
  with remediation instead of switching to `tcp-connect`.
- **No destructive probes.** Do not add payloads that modify state, authenticate,
  request routing tables or exploit anything.
- **Keep the CLI/JSON schema stable** unless the change is intentional and
  documented in `CHANGELOG.md`.

## Requirements

- JDK 21 (`java -version`)
- Maven 3.9+
- Optional: libpcap (macOS/Linux) or Npcap (Windows) plus capture privileges for
  raw technique work

## Build and test

```bash
./scripts/build.sh        # clean build + full test suite + shaded JAR
mvn -B test               # tests only
mvn -B -Dtest=TcpProbeTest test
```

The suite must pass on macOS, Linux and Windows. Tests must not contact public
hosts; use the loopback fixtures in `src/test/java/com/nps/support/TestServers.java`.

Tests that need privileges or real packets must be opt-in, separately named and
must skip (JUnit `Assumptions`) when the prerequisite is missing.

## Layout

| Package | Responsibility |
| --- | --- |
| `network` | target/CIDR/DNS/port parsing, rate limiting |
| `scanner.tcp`, `scanner.udp`, `scanner.raw` | probe engines |
| `scanner.raw.TcpProbe` | outgoing raw packet construction (unit tested) |
| `detection` | service and TLS identification |
| `analysis` | evidence-categorised local findings |
| `storage` | SQLite persistence, resume, comparison |
| `reporting` | txt/csv/json/xml/grepable exporters |
| `cli` | argument parsing, commands, rendering |

## Adding a raw technique

1. Add the flag set in `TcpProbe.flagsFor` and a classifier rule in
   `RawClassifier` that states what the reply can and cannot prove.
2. Extend `TcpProbeTest` so the outgoing frame's flag byte, ports, addresses,
   lengths and checksums are asserted.
3. Document the technique in `docs/SCAN_TECHNIQUES.md`, including what silence
   means for it.

## Adding a service probe

Only read-oriented requests. Record the fingerprint in
`ServiceInfo.details()` so a finding can cite it, and set confidence honestly:
`HIGH` requires a protocol response, `LOW` means port-based inference.

## Verification vocabulary

Use these labels, and only when they are true:

| Label | Meaning |
| --- | --- |
| Implemented | The code exists and is wired into the CLI. |
| Unit-tested | A deterministic test asserts the behaviour without network or privileges. |
| Integration-tested | A loopback fixture exercises the real code path. |
| Live-tested | Real packets or a real remote host were exercised, with evidence recorded. |
| CI-tested | The workflow ran and passed on that platform. |
| Experimental | Implemented but not verified live; treat results with caution. |
| Unsupported | Deliberately not implemented and rejected by the CLI. |

## Release process

1. Update the version in `pom.xml` and add a `CHANGELOG.md` entry (the JAR, the
   launchers and CI all derive the version from Maven, so nothing else needs it).
2. `./scripts/build.sh` — clean build, full test suite, shaded JAR, SBOM.
3. `./scripts/package.sh` — versioned ZIP with the JAR, SBOM, notices and launchers.
4. `./scripts/verify-dist.sh` — checksum, archive hygiene, required members,
   extraction, a full rebuild **with all tests** (no `-DskipTests`), JAR/help and
   exit-code checks, a packaged launcher (including a path with spaces), SBOM,
   notices and documentation validation.
5. Publish `dist/nps-<version>.zip` and its `.sha256` with the release notes.

The release is not accepted until a packaged launcher and the extracted source
have both been exercised. Windows launcher and CI results must be reported from an
actual Windows/CI run, not inferred from a compile.

See `README.md` for the supported-platform matrix and `docs/USAGE.md` for usage.
