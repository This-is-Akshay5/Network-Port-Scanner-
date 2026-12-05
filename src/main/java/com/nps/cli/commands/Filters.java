package com.nps.cli.commands;

import com.nps.cli.CliArgs;
import com.nps.exceptions.UsageException;
import com.nps.models.PortState;
import com.nps.models.ResultFilter;
import com.nps.models.Severity;
import com.nps.network.PortParser;

import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Builds result filters from CLI options. */
public final class Filters {

    private Filters() {
    }

    public static ResultFilter fromArgs(CliArgs args) {
        ResultFilter filter = ResultFilter.all();
        if (args.flag("open-only")) {
            filter = filter.withOpenOnly(true);
        }
        if (args.has("state")) {
            filter = filter.withStates(parseStates(args.values("state")));
        }
        if (args.has("service")) {
            filter = filter.withServices(parseList(args.values("service")));
        }
        if (args.has("severity")) {
            try {
                filter = filter.withMinSeverity(Severity.parse(required(args, "severity")));
            } catch (IllegalArgumentException e) {
                throw new UsageException(e.getMessage());
            }
        }
        if (args.has("host")) {
            filter = filter.withHost(required(args, "host"));
        }
        if (args.has("port-range")) {
            List<Integer> ports = PortParser.parse(required(args, "port-range"));
            filter = filter.withPortRange(ports.get(0), ports.get(ports.size() - 1));
        }
        return filter;
    }

    /** Default terminal display: hide closed ports, which are implicit. */
    public static ResultFilter terminalDefault() {
        return ResultFilter.all().withStates(EnumSet.of(PortState.OPEN, PortState.FILTERED,
                PortState.OPEN_OR_FILTERED, PortState.FILTERED_OR_UNKNOWN, PortState.UNFILTERED,
                PortState.ERROR));
    }

    public static Set<PortState> parseStates(List<String> values) {
        Set<PortState> states = EnumSet.noneOf(PortState.class);
        for (String raw : values) {
            for (String token : raw.split("[,\\s]+")) {
                if (token.isBlank()) {
                    continue;
                }
                try {
                    states.add(PortState.parse(token));
                } catch (IllegalArgumentException e) {
                    throw new UsageException(e.getMessage() + " (valid: open, closed, filtered, "
                            + "open|filtered, unfiltered, filtered|unknown, error, skipped, not-scanned)");
                }
            }
        }
        return states;
    }

    public static Set<String> parseList(List<String> values) {
        Set<String> out = new LinkedHashSet<>();
        for (String raw : values) {
            for (String token : raw.split("[,\\s]+")) {
                if (!token.isBlank()) {
                    out.add(token.trim().toLowerCase(Locale.ROOT));
                }
            }
        }
        return out;
    }

    private static String required(CliArgs args, String name) {
        return args.value(name).orElseThrow(() ->
                new UsageException("--" + name + " requires a value"));
    }
}
