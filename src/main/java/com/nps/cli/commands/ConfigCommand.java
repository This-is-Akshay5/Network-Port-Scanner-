package com.nps.cli.commands;

import com.nps.cli.CliArgs;
import com.nps.cli.TerminalOutput;
import com.nps.config.AppConfig;
import com.nps.config.ConfigStore;
import com.nps.exceptions.UsageException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

/** {@code nps config}: show or persist configuration values. */
public final class ConfigCommand {

    private static final Map<String, String> KEYS = new LinkedHashMap<>();

    static {
        KEYS.put("timeout", "per-probe timeout in ms");
        KEYS.put("read-timeout", "service detection read timeout in ms");
        KEYS.put("threads", "worker pool size");
        KEYS.put("retries", "retry count for failed probes");
        KEYS.put("rate", "probes per second (0 = unlimited)");
        KEYS.put("default-ports", "default --ports value");
        KEYS.put("default-scan-type", "default scan technique");
        KEYS.put("discovery", "ping, tcp, arp or none");
        KEYS.put("address-family", "auto, ipv4 or ipv6");
        KEYS.put("max-targets", "maximum expanded targets");
        KEYS.put("output-dir", "default report directory");
        KEYS.put("database", "SQLite database path");
        KEYS.put("color", "auto, always or never");
        KEYS.put("log-level", "error, warn, info, debug or off");
        KEYS.put("interface", "capture interface for raw scanning");
        KEYS.put("dns-timeout", "DNS resolution timeout in ms");
    }

    private final ConfigStore store;
    private final com.nps.cli.Ansi ansi;
    private final java.io.PrintStream out;

    public ConfigCommand(ConfigStore store, com.nps.cli.Ansi ansi, java.io.PrintStream out) {
        this.store = store;
        this.ansi = ansi;
        this.out = out;
    }

    public int run(CliArgs args) {
        args.allowOnly("set", "reset", "color", "log-level");
        AppConfig current = store.load();

        if (args.flag("reset")) {
            store.reset();
            out.println("configuration reset to defaults: " + store.path());
            return 0;
        }

        if (args.has("set")) {
            Properties properties = current.toProperties();
            for (String assignment : args.values("set")) {
                int equals = assignment.indexOf('=');
                if (equals <= 0) {
                    throw new UsageException("--set expects key=value, got: " + assignment);
                }
                String key = assignment.substring(0, equals).trim();
                String value = assignment.substring(equals + 1).trim();
                if (!KEYS.containsKey(key)) {
                    throw new UsageException("unknown configuration key: " + key
                            + " (available: " + String.join(", ", KEYS.keySet()) + ")");
                }
                properties.setProperty(key, value);
            }
            AppConfig updated;
            try {
                updated = AppConfig.fromProperties(properties, AppConfig.defaults());
            } catch (IllegalArgumentException e) {
                throw new UsageException(e.getMessage());
            }
            store.save(updated);
            out.println("configuration saved: " + store.path());
            return 0;
        }

        out.println(ansi.bold("Configuration") + " " + ansi.dim(store.path().toString()));
        out.println(TerminalOutput.kv("timeout", current.timeoutMs() + " ms"));
        out.println(TerminalOutput.kv("read-timeout", current.readTimeoutMs() + " ms"));
        out.println(TerminalOutput.kv("threads", Integer.toString(current.threads())));
        out.println(TerminalOutput.kv("retries", Integer.toString(current.retries())));
        out.println(TerminalOutput.kv("rate", current.rate() == 0
                ? "unlimited" : current.rate() + " probes/s"));
        out.println(TerminalOutput.kv("default-ports", current.defaultPorts()));
        out.println(TerminalOutput.kv("default-scan-type", current.defaultScanType()));
        out.println(TerminalOutput.kv("discovery", current.discovery().id()));
        out.println(TerminalOutput.kv("address-family", current.family().id()));
        out.println(TerminalOutput.kv("max-targets", Integer.toString(current.maxTargets())));
        out.println(TerminalOutput.kv("output-dir", current.outputDirectory().toString()));
        out.println(TerminalOutput.kv("database", current.databasePath().toString()));
        out.println(TerminalOutput.kv("color", current.colorMode()));
        out.println(TerminalOutput.kv("log-level", current.logLevel()));
        out.println(TerminalOutput.kv("interface",
                current.interfaceName() == null ? "(auto)" : current.interfaceName()));
        out.println(TerminalOutput.kv("dns-timeout", current.dnsTimeoutMs() + " ms"));
        out.println();
        out.println(ansi.dim("Update with: nps config --set threads=200"));
        return 0;
    }
}
