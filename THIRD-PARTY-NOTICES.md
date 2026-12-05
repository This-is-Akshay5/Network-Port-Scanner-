# Third-party notices

NPS bundles the following libraries in its executable JAR. Each is distributed
under its own licence; the authoritative licence text ships with the artifact in
the shaded JAR (`META-INF`) and at the project links below.

| Component | Version | Licence | Project |
| --- | --- | --- | --- |
| JLine | 3.30.17 | BSD-3-Clause | https://github.com/jline/jline3 |
| Jackson Databind / Core / Annotations | 2.18.11 | Apache-2.0 | https://github.com/FasterXML/jackson |
| sqlite-jdbc (Xerial) | 3.46.1.3 | Apache-2.0 | https://github.com/xerial/sqlite-jdbc |
| SQLite (bundled native library) | 3.46.1 | Public Domain | https://sqlite.org/copyright.html |
| SLF4J API and Simple | 2.0.16 | MIT | https://www.slf4j.org/license.html |
| Pcap4J Core | 1.8.2 | Apache-2.0 | https://github.com/kaitoy/pcap4j |
| JNA | 5.14.0 | Apache-2.0 / LGPL-2.1 (dual) | https://github.com/java-native-access/jna |

Test-only (not shipped in the executable JAR):

| Component | Version | Licence |
| --- | --- | --- |
| JUnit Jupiter | 5.11.0 | EPL-2.0 |

Native runtime requirements (not bundled): libpcap (BSD-3-Clause) on macOS/Linux
or Npcap (Npcap licence) on Windows, only for raw packet scanning.

The SBOM (`target/bom.json`, shipped as `sbom/bom.json`) lists the complete
dependency graph with versions and licences as resolved by Maven. This file is a
convenience summary, not a replacement for the licence texts in each artifact.