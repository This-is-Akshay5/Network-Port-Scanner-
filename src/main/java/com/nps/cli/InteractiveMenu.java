package com.nps.cli;

import org.jline.reader.EndOfFileException;
import org.jline.reader.LineReader;
import org.jline.reader.LineReaderBuilder;
import org.jline.reader.UserInterruptException;
import org.jline.terminal.Terminal;
import org.jline.terminal.TerminalBuilder;

import java.io.IOException;
import java.io.PrintStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** Numbered interactive menu. Every action delegates to the normal CLI parser. */
public final class InteractiveMenu {

    private static final String DEFAULT_TARGET = "127.0.0.1";
    private static final String DEFAULT_PORTS = "common";
    private static final String DEFAULT_UDP_PORTS = "53,67,68,69,123,161,500,1900,5353";

    private final Ansi ansi;
    private final PrintStream out;
    private final PrintStream err;
    private final Function<String[], Integer> dispatcher;

    public InteractiveMenu(Ansi ansi, PrintStream out, PrintStream err,
                           Function<String[], Integer> dispatcher) {
        this.ansi = ansi;
        this.out = out;
        this.err = err;
        this.dispatcher = dispatcher;
    }

    public int run() {
        Terminal terminal;
        try {
            terminal = TerminalBuilder.builder().system(true).dumb(true).build();
        } catch (IOException e) {
            err.println("error: cannot initialise terminal: " + e.getMessage());
            return 1;
        }
        LineReader reader = LineReaderBuilder.builder().terminal(terminal)
                .option(LineReader.Option.DISABLE_EVENT_EXPANSION, true)
                .build();
        while (true) {
            printMenu();
            String choice;
            try {
                choice = reader.readLine("nps> ").trim();
            } catch (UserInterruptException e) {
                break;
            } catch (EndOfFileException e) {
                break;
            }
            if (choice.isEmpty()) {
                continue;
            }
            if (choice.equals("0") || choice.equalsIgnoreCase("q") || choice.equalsIgnoreCase("exit")) {
                return 0;
            }
            try {
                int code = handle(choice, reader);
                if (code == Integer.MIN_VALUE) {
                    return 0;
                }
                if (code != 0) {
                    out.println(ansi.dim("exit code " + code));
                }
            } catch (RuntimeException e) {
                err.println(ansi.red("error: ") + e.getMessage());
            }
            out.println();
        }
        return 0;
    }

    private void printMenu() {
        out.println();
        out.println(ansi.bold("NPS - NETWORK PORT SCANNER"));
        out.println(ansi.dim("Version " + HelpText.VERSION));
        out.println();
        out.println("  1. Quick TCP Scan");
        out.println("  2. Custom TCP Scan");
        out.println("  3. UDP Scan");
        out.println("  4. Advanced TCP Scan");
        out.println("  5. Network Discovery");
        out.println("  6. Service Detection");
        out.println("  7. Security Assessment");
        out.println("  8. Scan History");
        out.println("  9. Compare Scans");
        out.println(" 10. Export Reports");
        out.println(" 11. Configuration");
        out.println("  0. Exit");
        out.println();
    }

    private int handle(String choice, LineReader reader) {
        switch (choice) {
            case "1": {
                String target = ask(reader, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", DEFAULT_PORTS,
                        "--scan-type", "tcp-connect");
            }
            case "2": {
                String target = ask(reader, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(reader, "Ports", DEFAULT_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--scan-type", "tcp-connect");
            }
            case "3": {
                String target = ask(reader, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(reader, "UDP ports", DEFAULT_UDP_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--scan-type", "udp");
            }
            case "4": {
                String target = ask(reader, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(reader, "Ports", DEFAULT_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                String technique = ask(reader, "Technique (syn/ack/fin/null/xmas)", "syn");
                if (technique == null) {
                    return Integer.MIN_VALUE;
                }
                String normalized = technique.toLowerCase();
                if (!normalized.equals("syn") && !normalized.equals("ack")
                        && !normalized.equals("fin") && !normalized.equals("null")
                        && !normalized.equals("xmas")) {
                    throw new IllegalArgumentException("technique must be syn, ack, fin, null or xmas");
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--scan-type", normalized);
            }
            case "5": {
                String target = ask(reader, "Target or CIDR", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--discover");
            }
            case "6": {
                String target = ask(reader, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(reader, "Ports", DEFAULT_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--service-detection", "--banner-grab");
            }
            case "7": {
                String target = ask(reader, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(reader, "Ports", DEFAULT_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--service-detection", "--banner-grab", "--verbose");
            }
            case "8":
                return dispatch("history");
            case "9": {
                String first = ask(reader, "First scan id", "");
                String second = ask(reader, "Second scan id", "");
                if (first == null || second == null || first.isBlank() || second.isBlank()) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("compare", "--first", first.trim(), "--second", second.trim());
            }
            case "10": {
                String scanId = ask(reader, "Scan id", "");
                if (scanId == null || scanId.isBlank()) {
                    return Integer.MIN_VALUE;
                }
                String format = ask(reader, "Format (txt/csv/json/xml/grepable)", "json");
                if (format == null) {
                    return Integer.MIN_VALUE;
                }
                String output = ask(reader, "Output path (blank for default)", "");
                if (output == null) {
                    return Integer.MIN_VALUE;
                }
                List<String> argv = new ArrayList<>(List.of("export", "--scan-id",
                        scanId.trim(), "--format", format.trim()));
                if (!output.isBlank()) {
                    argv.add("--output");
                    argv.add(output.trim());
                }
                return dispatcher.apply(argv.toArray(new String[0]));
            }
            case "11":
                return dispatch("config");
            default:
                throw new IllegalArgumentException("unknown selection: " + choice);
        }
    }

    private int dispatch(String... argv) {
        return dispatcher.apply(argv);
    }

    private String ask(LineReader reader, String label, String fallback) {
        String prompt = fallback == null || fallback.isEmpty()
                ? label + ": " : label + " [" + fallback + "]: ";
        String value;
        try {
            value = reader.readLine(prompt).trim();
        } catch (UserInterruptException | EndOfFileException e) {
            return null;
        }
        if (value.isEmpty()) {
            return fallback;
        }
        return value;
    }

    static Map<String, String> options(String... pairs) {
        Map<String, String> map = new LinkedHashMap<>();
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            map.put(pairs[i], pairs[i + 1]);
        }
        return map;
    }
}
