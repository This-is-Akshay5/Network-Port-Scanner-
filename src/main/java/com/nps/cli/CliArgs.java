package com.nps.cli;

import com.nps.exceptions.UsageException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Parsed command line. Parsing is strict: unknown options, missing values and
 * unsupported short options are usage errors rather than silently ignored.
 */
public final class CliArgs {

    public static final Set<String> COMMANDS = Set.of(
            "scan", "history", "compare", "resume", "export", "delete", "config", "doctor",
            "help", "version", "interactive");

    private static final Set<String> VALUE_OPTIONS = Set.of(
            "target", "targets-file", "ports", "top-ports", "scan-type", "protocol", "timeout",
            "read-timeout", "retries", "threads", "rate", "state", "service", "severity", "host",
            "port-range", "output", "format", "scan-id", "first", "second", "interface", "limit",
            "max-targets", "dns-timeout", "color", "log-level", "set", "resume", "technique",
            "udp-payload", "config", "max-probes", "max-duration", "multicast", "fallback");

    private static final Set<String> FLAG_OPTIONS = Set.of(
            "no-ping", "ipv4", "ipv6", "service-detection", "banner-grab", "open-only", "verbose",
            "help", "overwrite", "yes", "version", "discover", "reset", "json",
            "allow-large-scan", "reverse-dns");

    private final String command;
    private final Map<String, List<String>> values = new LinkedHashMap<>();
    private final Set<String> flags = new LinkedHashSet<>();
    private final List<String> positionals = new ArrayList<>();

    private CliArgs(String command) {
        this.command = command;
    }

    public static CliArgs parse(String[] argv) {
        List<String> tokens = new ArrayList<>();
        if (argv != null) {
            for (String token : argv) {
                if (token != null) {
                    tokens.add(token);
                }
            }
        }
        String command = "interactive";
        int index = 0;
        if (!tokens.isEmpty() && !tokens.get(0).startsWith("-")) {
            String candidate = tokens.get(0).toLowerCase(Locale.ROOT);
            if (!COMMANDS.contains(candidate)) {
                throw new UsageException("unknown command: " + tokens.get(0)
                        + " (try 'nps --help')");
            }
            command = candidate;
            index = 1;
        }
        CliArgs args = new CliArgs(command);

        while (index < tokens.size()) {
            String token = tokens.get(index);
            if (token.equals("--")) {
                index++;
                while (index < tokens.size()) {
                    args.positionals.add(tokens.get(index++));
                }
                break;
            }
            if (token.startsWith("--")) {
                String body = token.substring(2);
                String name;
                String inline = null;
                int equals = body.indexOf('=');
                if (equals >= 0) {
                    name = body.substring(0, equals);
                    inline = body.substring(equals + 1);
                } else {
                    name = body;
                }
                name = name.toLowerCase(Locale.ROOT);
                if (FLAG_OPTIONS.contains(name)) {
                    if (inline != null) {
                        throw new UsageException("option --" + name + " does not take a value");
                    }
                    args.flags.add(name);
                    index++;
                    continue;
                }
                if (VALUE_OPTIONS.contains(name)) {
                    String value = inline;
                    if (value == null) {
                        if (index + 1 >= tokens.size()) {
                            throw new UsageException("option --" + name + " requires a value");
                        }
                        String next = tokens.get(index + 1);
                        if (next.startsWith("--")) {
                            throw new UsageException("option --" + name + " requires a value");
                        }
                        value = tokens.get(++index);
                    }
                    if (value.isEmpty()) {
                        throw new UsageException("option --" + name + " requires a non-empty value");
                    }
                    args.values.computeIfAbsent(name, key -> new ArrayList<>()).add(value);
                    index++;
                    continue;
                }
                throw new UsageException("unknown option: --" + name + " (try 'nps --help')");
            }
            if (token.startsWith("-") && token.length() > 1) {
                throw new UsageException("short options are not supported: " + token
                        + " (use the long form, e.g. --help)");
            }
            args.positionals.add(token);
            index++;
        }
        return args;
    }

    public static CliArgs interactive() {
        return new CliArgs("interactive");
    }

    /** Builds arguments programmatically (used by the interactive menu). */
    public static CliArgs of(String command, Map<String, String> options) {
        CliArgs args = new CliArgs(command);
        if (options != null) {
            options.forEach((key, value) -> {
                if (value == null) {
                    return;
                }
                if (FLAG_OPTIONS.contains(key) && (value.isEmpty())) {
                    args.flags.add(key);
                } else {
                    args.values.computeIfAbsent(key, k -> new ArrayList<>()).add(value);
                }
            });
        }
        return args;
    }

    public String command() {
        return command;
    }

    public boolean has(String name) {
        return values.containsKey(name) || flags.contains(name);
    }

    public boolean flag(String name) {
        return flags.contains(name);
    }

    public Optional<String> value(String name) {
        List<String> list = values.get(name);
        return list == null || list.isEmpty() ? Optional.empty() : Optional.of(list.get(list.size() - 1));
    }

    public String valueOrDefault(String name, String fallback) {
        return value(name).orElse(fallback);
    }

    public List<String> values(String name) {
        return values.getOrDefault(name, List.of());
    }

    public List<String> positionals() {
        return List.copyOf(positionals);
    }

    public Set<String> usedOptions() {
        Set<String> used = new LinkedHashSet<>(values.keySet());
        used.addAll(flags);
        return used;
    }

    /** Rejects options that do not belong to a command. */
    public void allowOnly(String... allowed) {
        Set<String> permitted = Set.of(allowed);
        List<String> unexpected = new ArrayList<>();
        for (String option : usedOptions()) {
            if (!permitted.contains(option)) {
                unexpected.add("--" + option);
            }
        }
        if (!unexpected.isEmpty()) {
            throw new UsageException("option(s) not valid for '" + command + "': "
                    + String.join(", ", unexpected));
        }
        if (!positionals.isEmpty()) {
            throw new UsageException("unexpected argument(s) for '" + command + "': "
                    + String.join(" ", positionals));
        }
    }

    public int intValue(String name, int fallback) {
        String raw = value(name).orElse(null);
        if (raw == null) {
            return fallback;
        }
        if (!isAsciiInteger(raw.trim())) {
            throw new UsageException("--" + name + " expects an integer, got: " + raw);
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            throw new UsageException("--" + name + " expects an integer, got: " + raw);
        }
    }

    public long longValue(String name, long fallback) {
        String raw = value(name).orElse(null);
        if (raw == null) {
            return fallback;
        }
        if (!isAsciiInteger(raw.trim())) {
            throw new UsageException("--" + name + " expects a number, got: " + raw);
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            throw new UsageException("--" + name + " expects a number, got: " + raw);
        }
    }

    /**
     * Numeric option values must use ASCII digits. Java also accepts non-ASCII
     * digits (for example Arabic-Indic) which would make the CLI ambiguous.
     */
    static boolean isAsciiInteger(String value) {
        if (value.isEmpty()) {
            return false;
        }
        for (int index = 0; index < value.length(); index++) {
            char c = value.charAt(index);
            if (index == 0 && (c == '+' || c == '-')) {
                continue;
            }
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
