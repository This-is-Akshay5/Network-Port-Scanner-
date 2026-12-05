package com.nps.cli;

/** Help and usage text. Kept free of terminal styling so pipes stay clean. */
public final class HelpText {

    /**
     * The packaged version, read from the JAR manifest so it is never duplicated in
     * source. Running from an unpackaged class directory reports {@code development}.
     */
    public static final String VERSION = resolveVersion();

    private static String resolveVersion() {
        String version = HelpText.class.getPackage().getImplementationVersion();
        return version == null || version.isBlank() ? "development" : version;
    }

    private HelpText() {
    }

    public static String banner(Ansi ansi) {
        return ansi.bold("NPS") + " - NETWORK PORT SCANNER" + System.lineSeparator()
                + ansi.dim("Version " + VERSION) + System.lineSeparator()
                + ansi.dim("Console TCP/UDP/raw port scanner for IPv4 and IPv6") + System.lineSeparator();
    }

    public static String main(Ansi ansi) {
        StringBuilder sb = new StringBuilder();
        sb.append(banner(ansi)).append(System.lineSeparator());
        sb.append("USAGE").append(System.lineSeparator());
        sb.append("  nps scan --target <targets> [--ports <spec> | --top-ports <n>] [options]")
                .append(System.lineSeparator());
        sb.append("  nps history [--limit <n>]").append(System.lineSeparator());
        sb.append("  nps compare --first <id> --second <id>").append(System.lineSeparator());
        sb.append("  nps resume --scan-id <id>").append(System.lineSeparator());
        sb.append("  nps export --scan-id <id> --format <format> [--output <path>]")
                .append(System.lineSeparator());
        sb.append("  nps delete --scan-id <id> --yes").append(System.lineSeparator());
        sb.append("  nps config [--set key=value]").append(System.lineSeparator());
        sb.append("  nps doctor").append(System.lineSeparator());
        sb.append("  nps interactive").append(System.lineSeparator());
        sb.append(System.lineSeparator());

        sb.append("COMMANDS").append(System.lineSeparator());
        sb.append("  scan         Run a scan (default command when options are supplied).")
                .append(System.lineSeparator());
        sb.append("  history      List completed and interrupted scans.").append(System.lineSeparator());
        sb.append("  compare      Compare two stored scans.").append(System.lineSeparator());
        sb.append("  resume       Continue an interrupted scan without duplicate results.")
                .append(System.lineSeparator());
        sb.append("  export       Export a stored scan as txt, csv, json, xml or grepable.")
                .append(System.lineSeparator());
        sb.append("  delete       Delete a stored scan and its results.").append(System.lineSeparator());
        sb.append("  config       Show or update persisted configuration.").append(System.lineSeparator());
        sb.append("  doctor       Report platform, privileges, libpcap and database status.")
                .append(System.lineSeparator());
        sb.append("  interactive  Numbered menu mode (default when no arguments are given).")
                .append(System.lineSeparator());
        sb.append(System.lineSeparator());

        sb.append("TARGETS").append(System.lineSeparator());
        sb.append("  --target <spec>        IPv4, IPv6, hostname, comma list, IPv4 range or CIDR.")
                .append(System.lineSeparator());
        sb.append("  --targets-file <path>  Hostlist file (one target per line, # comments).")
                .append(System.lineSeparator());
        sb.append("  --max-targets <n>      Refuse to expand beyond n targets (default 256).")
                .append(System.lineSeparator());
        sb.append("  --max-probes <n>       Refuse a plan above n probes (default 500000).")
                .append(System.lineSeparator());
        sb.append("  --allow-large-scan     Explicitly allow a plan above the probe budget.")
                .append(System.lineSeparator());
        sb.append("  --ipv4 / --ipv6        Restrict resolution to one address family.")
                .append(System.lineSeparator());
        sb.append("  --no-ping              Skip host discovery and scan targets directly (-Pn).")
                .append(System.lineSeparator());
        sb.append("  --discover             Run host discovery only and list responsive hosts.")
                .append(System.lineSeparator());
        sb.append("  --multicast <proto>    With --discover: mdns or ssdp multicast discovery.")
                .append(System.lineSeparator());
        sb.append("  --reverse-dns           Resolve PTR names for targets (opt-in; adds latency)")
                .append(System.lineSeparator());
        sb.append(System.lineSeparator());

        sb.append("PORTS").append(System.lineSeparator());
        sb.append("  --ports <spec>         e.g. 22,80,443,1000-2000,1-65535")
                .append(System.lineSeparator());
        sb.append("  --top-ports <n>        common (36 ports), 100, 1000")
                .append(System.lineSeparator());
        sb.append(System.lineSeparator());

        sb.append("SCANNING").append(System.lineSeparator());
        sb.append("  --scan-type <type>     tcp-connect | syn | udp | ack | fin | null | xmas")
                .append(System.lineSeparator());
        sb.append("  --protocol <proto>     tcp or udp (inferred from --scan-type)")
                .append(System.lineSeparator());
        sb.append("  --timeout <ms>         Per-probe timeout (default 1000)").append(System.lineSeparator());
        sb.append("  --read-timeout <ms>    Service detection read timeout (default 2000)")
                .append(System.lineSeparator());
        sb.append("  --retries <n>          Retry failed probes (default 1)").append(System.lineSeparator());
        sb.append("  --threads <n>          Worker pool size (default 100)").append(System.lineSeparator());
        sb.append("  --rate <n>             Probe rate per second, 0 = unlimited (default 500)")
                .append(System.lineSeparator());
        sb.append("  --max-duration <s>     Overall deadline for scans, --discover and --multicast;")
                .append(System.lineSeparator());
        sb.append("  --interface <name>     Capture interface for raw scanning")
                .append(System.lineSeparator());
        sb.append("  --fallback <mode>      With a raw scan type: tcp-connect to continue when")
                .append(System.lineSeparator());
        sb.append("                         libpcap/Npcap or capture privileges are unavailable")
                .append(System.lineSeparator());
        sb.append("  --service-detection   Detect services and versions from evidence")
                .append(System.lineSeparator());
        sb.append("  --banner-grab          Collect service banners on open ports")
                .append(System.lineSeparator());
        sb.append("  --resume <id>          Resume a stored scan by id").append(System.lineSeparator());
        sb.append("  --verbose              Show capability and discovery details")
                .append(System.lineSeparator());
        sb.append(System.lineSeparator());

        sb.append("FILTERING").append(System.lineSeparator());
        sb.append("  --open-only            Only open ports").append(System.lineSeparator());
        sb.append("  --state <s>            Comma list of states (open, closed, filtered, ... )")
                .append(System.lineSeparator());
        sb.append("  --service <s>          Comma list of services").append(System.lineSeparator());
        sb.append("  --host <pattern>       Substring match on target or address")
                .append(System.lineSeparator());
        sb.append("  --port-range <min-max> Port range filter").append(System.lineSeparator());
        sb.append("  --severity <level>     Minimum finding severity for findings")
                .append(System.lineSeparator());
        sb.append(System.lineSeparator());

        sb.append("REPORTING").append(System.lineSeparator());
        sb.append("  --output <path>        Output file (parent directory must exist)")
                .append(System.lineSeparator());
        sb.append("  --format <format>      txt | csv | json | xml | grepable").append(System.lineSeparator());
        sb.append("  --overwrite            Replace an existing output file").append(System.lineSeparator());
        sb.append(System.lineSeparator());

        sb.append("OTHER").append(System.lineSeparator());
        sb.append("  --color <mode>         auto | always | never").append(System.lineSeparator());
        sb.append("  --log-level <level>    error | warn | info | debug | off").append(System.lineSeparator());
        sb.append("  --help                 Show this help").append(System.lineSeparator());
        sb.append("  --version              Show the version").append(System.lineSeparator());
        sb.append(System.lineSeparator());

        sb.append("EXAMPLES").append(System.lineSeparator());
        sb.append("  nps scan --target 192.168.1.10 --ports 1-1024 --scan-type tcp-connect")
                .append(System.lineSeparator());
        sb.append("  nps scan --target example.local --top-ports 1000").append(System.lineSeparator());
        sb.append("  nps scan --target 192.168.1.10 --ports 53,67,123 --scan-type udp")
                .append(System.lineSeparator());
        sb.append("  nps scan --target 192.168.1.0/24 --discover").append(System.lineSeparator());
        sb.append("  nps export --scan-id 1 --format json --output reports/scan1.json")
                .append(System.lineSeparator());
        sb.append(System.lineSeparator());

        sb.append("NOTES").append(System.lineSeparator());
        sb.append("  TCP connect and UDP scanning need no elevated privileges.").append(System.lineSeparator());
        sb.append("  Raw techniques (syn, ack, fin, null, xmas) require libpcap/Npcap and")
                .append(System.lineSeparator());
        sb.append("  capture privileges. NPS reports the missing prerequisite and exits; it never")
                .append(System.lineSeparator());
        sb.append("  silently switches to a socket technique. Raw scanning supports IPv4 only.")
                .append(System.lineSeparator());
        sb.append("  --fallback tcp-connect is explicit: scan metadata and every report keep the")
                .append(System.lineSeparator());
        sb.append("  requested and actual techniques separate, and connect results are never")
                .append(System.lineSeparator());
        sb.append("  labelled as SYN/FIN/NULL/XMAS results.")
                .append(System.lineSeparator());
        sb.append("  Raw TCP results are never proof of a listening service for FIN/NULL/XMAS.")
                .append(System.lineSeparator());
        sb.append("  NPS does not promise exact Nmap command-line compatibility.")
                .append(System.lineSeparator());
        sb.append("  Exit codes: 0 completed, 2 usage/target/configuration error,")
                .append(System.lineSeparator());
        sb.append("  1 runtime failure, 3 raw scanning unavailable.")
                .append(System.lineSeparator());
        sb.append("  Scan only networks you own or are authorised to test.").append(System.lineSeparator());
        return sb.toString();
    }

    public static String version() {
        return "NPS - NETWORK PORT SCANNER " + VERSION;
    }
}
