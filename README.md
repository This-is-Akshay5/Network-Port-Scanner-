# NPS \| Network Port Scanner

NPS is a Java based network port scanner built to make network discovery
and security checks easier to run from the terminal. It brings common
scanning tasks, service identification, scan history and report
generation together in one place.

The project is developed by **Akshay Prabakar**.

> Use NPS only on systems and networks you own or have permission to
> assess.

## What NPS can do

-   **TCP scanning:** Check ports using TCP connect and advanced raw
    packet techniques.
-   **UDP scanning:** Probe UDP services and interpret responses.
-   **Host discovery:** Find responsive devices across authorised
    networks.
-   **Service detection:** Identify services using banners and protocol
    based checks.
-   **Security assessment:** Highlight observed service exposure and
    configuration concerns.
-   **Scan history:** Store results locally, resume interrupted scans
    and compare previous scans.
-   **Reports:** Export results as TXT, CSV, JSON, XML or grepable
    output.
-   **Network discovery:** Discover mDNS and SSDP services on supported
    networks.
-   **Interactive terminal menu:** Run common tasks through a simple
    numbered menu.

## Built with

-   Java 21
-   Maven
-   SQLite
-   JLine

## Requirements

-   Java 21 or newer
-   Maven 3.9 or newer to build from source

Raw packet scanning may also require platform specific packet capture
support and permissions. Ordinary TCP connect scans, UDP scans and
service detection can be run without elevated privileges.

## Run NPS

Open Terminal and move into the project directory:

``` bash
cd Network-Port-Scanner
```

Start the interactive menu:

``` bash
./scripts/run.sh
```

The menu provides the following options:

    Option Feature
  -------- ---------------------
         1 Quick TCP Scan
         2 Custom TCP Scan
         3 UDP Scan
         4 Advanced TCP Scan
         5 Network Discovery
         6 Service Detection
         7 Security Assessment
         8 Scan History
         9 Compare Scans
        10 Export Reports
        11 Configuration
        12 mDNS Discovery
        13 SSDP Discovery
         0 Exit

Select an option and follow the prompts.

## Build from source

Build the project and run its test suite:

``` bash
./scripts/build.sh
```

You can also run the tests directly with Maven:

``` bash
mvn -B test
```

The executable JAR is generated at:

``` text
target/NPS-Network-Port-Scanner-1.0.6.jar
```

Run the JAR:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar
```

To see command help:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar --help
```

## Quick examples

Scan the common ports on your own machine:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar scan --target 127.0.0.1
```

Scan a specific range of ports:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar scan --target 192.168.1.10 --ports 1-1024
```

Run service detection:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar scan --target 192.168.1.10 --ports 1-1024 --service-detection
```

Run a UDP scan:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar scan --target 192.168.1.10 --ports 53,67,123 --scan-type udp
```

View saved scans:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar history
```

Compare two scans:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar compare --first 1 --second 2
```

Export a scan:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar export --scan-id 1 --format json --output reports/scan.json
```

Replace the example IP addresses with targets you are authorised to
test.

## Scan techniques

  Technique       Description
  --------------- ----------------------------------------------------
  `tcp-connect`   Establishes a TCP connection to check a port.
  `udp`           Sends UDP probes and evaluates the responses.
  `syn`           Uses TCP SYN probes.
  `ack`           Uses TCP ACK probes to examine firewall behaviour.
  `fin`           Sends TCP FIN probes.
  `null`          Sends TCP packets without flags.
  `xmas`          Sends TCP FIN, PSH and URG flags.

TCP connect is the default technique. Raw packet techniques require the
relevant packet capture permissions on the host.

## Scan history and local data

NPS stores scan results in a local SQLite database. You can review
previous scans, resume interrupted work, compare results and export
reports.

Default database locations:

  Platform   Location
  ---------- --------------------------------------------
  macOS      `~/Library/Application Support/NPS/nps.db`
  Linux      `$HOME/.local/share/nps/nps.db`
  Windows    `%APPDATA%\\NPS\\nps.db`

You can change the database path through the configuration command or by
setting `NPS_HOME`.

## Configuration

View the current configuration:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar config
```

Examples:

``` bash
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar config --set default-ports=1000
java -jar target/NPS-Network-Port-Scanner-1.0.6.jar config --set threads=200
```

## Project documentation

Additional technical details and usage guidance are available in the
repository:

-   [Architecture](docs/ARCHITECTURE.md)
-   [Usage guide](docs/USAGE.md)
-   [Scan techniques](docs/SCAN_TECHNIQUES.md)
-   [Raw packet verification](docs/RAW_VERIFICATION.md)
-   [Security policy](SECURITY.md)
-   [Changelog](CHANGELOG.md)
-   [Contributing](CONTRIBUTING.md)

## License

NPS is released under the MIT License. See [LICENSE](LICENSE).
