package com.nps.cli.commands;

import com.nps.cli.Ansi;
import com.nps.cli.CliArgs;
import com.nps.cli.TerminalOutput;
import com.nps.config.AppConfig;
import com.nps.config.ConfigStore;
import com.nps.config.PlatformInfo;
import com.nps.discovery.MulticastCapability;
import com.nps.exceptions.NpsException;
import com.nps.scanner.raw.RawBackendStatus;
import com.nps.scanner.raw.RawScanner;
import com.nps.storage.Database;

import java.io.PrintStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** {@code nps doctor}: platform, privilege, database and configuration health. */
public final class DoctorCommand {

    private final PlatformInfo platform;
    private final ConfigStore store;
    private final Ansi ansi;
    private final PrintStream out;

    public DoctorCommand(PlatformInfo platform, ConfigStore store, Ansi ansi, PrintStream out) {
        this.platform = platform;
        this.store = store;
        this.ansi = ansi;
        this.out = out;
    }

    public int run(CliArgs args) {
        args.allowOnly("color", "log-level", "verbose");
        AppConfig config;
        try {
            config = store.load();
        } catch (NpsException e) {
            out.println(ansi.yellow("! ") + e.getMessage());
            config = AppConfig.defaults();
        }

        out.println(ansi.bold("Environment"));
        out.println(TerminalOutput.kv("OS", platform.osName() + " " + platform.osVersion()));
        out.println(TerminalOutput.kv("Architecture", platform.arch() + (platform.isArm() ? " (arm)" : "")));
        out.println(TerminalOutput.kv("Java", platform.javaVersion() + " (" + platform.javaVendor() + ")"));
        out.println(TerminalOutput.kv("Processors", Integer.toString(
                Runtime.getRuntime().availableProcessors())));
        out.println(TerminalOutput.kv("Data directory", platform.dataDirectory().toString()));
        out.println(TerminalOutput.kv("Database", config.databasePath().toString()));
        out.println(TerminalOutput.kv("Configuration", store.path().toString()));
        out.println(TerminalOutput.kv("Output directory", config.outputDirectory().toString()));

        out.println();
        out.println(ansi.bold("Interfaces"));
        boolean ipv4 = false;
        boolean ipv6 = false;
        List<String> lines = new ArrayList<>();
        try {
            for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                StringBuilder addresses = new StringBuilder();
                for (var address : Collections.list(nif.getInetAddresses())) {
                    if (address instanceof Inet4Address) {
                        ipv4 = true;
                    }
                    if (address instanceof Inet6Address) {
                        ipv6 = true;
                    }
                    if (!addresses.isEmpty()) {
                        addresses.append(", ");
                    }
                    addresses.append(address.getHostAddress());
                }
                if (!addresses.isEmpty()) {
                    lines.add(TerminalOutput.pad(nif.getName(), 10)
                            + (nif.isUp() ? "up  " : "down") + "  " + addresses);
                }
            }
        } catch (SocketException e) {
            out.println(ansi.yellow("! ") + "cannot enumerate interfaces: " + e.getMessage());
        }
        for (String line : lines) {
            out.println("  " + line);
        }
        out.println(TerminalOutput.kv("IPv4 support", ipv4 ? "available" : "not available"));
        out.println(TerminalOutput.kv("IPv6 support", ipv6 ? "available" : "not available"));

        out.println();
        out.println(ansi.bold("Raw packet backend"));
        RawBackendStatus status = RawScanner.probe(config.interfaceName());
        out.println(TerminalOutput.kv("Status", status.available()
                ? ansi.green("available") : ansi.yellow("unavailable")));
        out.println(TerminalOutput.kv("Class", status.kind().label()));
        if (status.available()) {
            out.println(TerminalOutput.kv("libpcap", status.libpcapVersion()));
            out.println(TerminalOutput.kv("Interface", status.interfaceName()));
            out.println(TerminalOutput.kv("Capture handle", "opened (capability verified)"));
            out.println(TerminalOutput.kv("Live raw scan", "not tested by doctor; see docs/RAW_VERIFICATION.md"));
        } else {
            out.println(TerminalOutput.kv("Reason", status.detail()));
            out.println(ansi.dim(status.prerequisite()));
        }
        out.println();
        out.println(ansi.bold("Native dependencies"));
        out.println(TerminalOutput.kv("pcap4j", "loaded (Java)"));
        out.println(TerminalOutput.kv("libpcap/Npcap", status.available()
                ? status.libpcapVersion() : "unavailable on this host"));
        out.println();
        out.println(ansi.bold("Scan capabilities"));
        out.println(TerminalOutput.kv("TCP connect", ansi.green("available")));
        out.println(TerminalOutput.kv("UDP", ansi.green("available")));
        out.println(TerminalOutput.kv("Raw TCP IPv4", status.available()
                ? ansi.green("available") : ansi.yellow("unavailable"))
                + (status.available() ? " (SYN, ACK, FIN, NULL, XMAS)" : ""));
        out.println(TerminalOutput.kv("Raw TCP IPv6", "unsupported by implementation"
                + " (IPv4/Ethernet backend; use --scan-type tcp-connect)"));
        out.println(TerminalOutput.kv("Raw TCP loopback", "unsupported by implementation"
                + " (loopback uses DLT_NULL framing; use --scan-type tcp-connect)"));

        out.println();
        out.println(ansi.bold("Multicast discovery"));
        MulticastCapability.Result multicast = MulticastCapability.probe();
        out.println(TerminalOutput.kv("Capability", multicast.available()
                ? ansi.green("available") : ansi.yellow("unavailable")));
        out.println(TerminalOutput.kv("Interfaces", multicast.interfaces().isEmpty()
                ? "none multicast-capable" : String.join(", ", multicast.interfaces())));
        if (multicast.available()) {
            out.println(TerminalOutput.kv("mDNS", "224.0.0.251:5353 (IPv4)"
                    + " / ff02::fb:5353 (IPv6 interface)"));
            out.println(TerminalOutput.kv("SSDP", "239.255.255.250:1900 (IPv4)"));
        } else {
            out.println(TerminalOutput.kv("Reason", multicast.detail()));
        }
        out.println(TerminalOutput.kv("Live discovery", "not tested by doctor; see"
                + " docs/RAW_VERIFICATION.md"));

        out.println();
        out.println(ansi.bold("Not available on this platform"));
        out.println("  raw IPv6 scanning (IPv4/Ethernet backend; documented limitation)");
        out.println("  raw scanning of loopback interfaces (no Ethernet framing)");
        out.println("  MAC address discovery on non-Ethernet links");
        out.println(ansi.dim("  Live raw capture is not verified by doctor; see"
                + " docs/RAW_VERIFICATION.md"));

        out.println();
        out.println(ansi.bold("Database"));
        try (Database database = new Database(config.databasePath())) {
            database.migrate();
            List<String> integrity = database.integrityCheck();
            boolean ok = integrity.size() == 1 && "ok".equalsIgnoreCase(integrity.get(0));
            out.println(TerminalOutput.kv("Integrity", ok
                    ? ansi.green("ok") : ansi.red(String.join("; ", integrity))));
            out.println(TerminalOutput.kv("Journal mode", database.journalMode()));
            out.println(TerminalOutput.kv("Schema version", Integer.toString(
                    database.schemaVersion()) + " (applied: "
                    + database.appliedMigrations() + ")"));
        } catch (NpsException e) {
            out.println(TerminalOutput.kv("Status", ansi.red("unavailable")));
            out.println("  " + e.getMessage());
        }
        return 0;
    }
}
