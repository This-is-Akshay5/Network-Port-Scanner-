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

    /**
     * Terminal input source. Production uses JLine; tests supply a scripted
     * source through {@link #run(MenuInput)}, so menu navigation, validation
     * and cancellation are exercised deterministically without a real terminal.
     */
    @FunctionalInterface
    public interface MenuInput {
        String readLine(String prompt) throws MenuInputException;
    }

    /** Why interactive input ended: Ctrl+C or end of input (EOF). */
    public static final class MenuInputException extends Exception {

        /** Input ending kinds the menu handles without crashing. */
        public enum Kind {
            INTERRUPTED,
            END_OF_INPUT
        }

        private final Kind kind;

        public MenuInputException(Kind kind) {
            super(kind == Kind.INTERRUPTED ? "input interrupted" : "end of input",
                    null, false, false);
            this.kind = kind;
        }

        public Kind kind() {
            return kind;
        }
    }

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
        return run(prompt -> {
            try {
                return reader.readLine(prompt);
            } catch (UserInterruptException e) {
                throw new MenuInputException(MenuInputException.Kind.INTERRUPTED);
            } catch (EndOfFileException e) {
                throw new MenuInputException(MenuInputException.Kind.END_OF_INPUT);
            }
        });
    }

    /** Runs the menu against a supplied input source (used by the automated tests). */
    public int run(MenuInput input) {
        while (true) {
            printMenu();
            String choice;
            try {
                choice = input.readLine("nps> ").trim();
            } catch (MenuInputException e) {
                if (e.kind() == MenuInputException.Kind.INTERRUPTED) {
                    out.println(ansi.dim("cancelled"));
                }
                break;
            }
            if (choice.isEmpty()) {
                continue;
            }
            if (choice.equals("0") || choice.equalsIgnoreCase("q") || choice.equalsIgnoreCase("exit")) {
                return 0;
            }
            try {
                int code = handle(choice, input);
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
        out.println(" 12. mDNS Discovery");
        out.println(" 13. SSDP Discovery");
        out.println("  0. Exit");
        out.println();
    }

    private int handle(String choice, MenuInput input) {
        switch (choice) {
            case "1": {
                String target = ask(input, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", DEFAULT_PORTS,
                        "--scan-type", "tcp-connect");
            }
            case "2": {
                String target = ask(input, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(input, "Ports", DEFAULT_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--scan-type", "tcp-connect");
            }
            case "3": {
                String target = ask(input, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(input, "UDP ports", DEFAULT_UDP_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--scan-type", "udp");
            }
            case "4": {
                String target = ask(input, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(input, "Ports", DEFAULT_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                String technique = ask(input, "Technique (syn/ack/fin/null/xmas)", "syn");
                if (technique == null) {
                    return Integer.MIN_VALUE;
                }
                String normalized = technique.toLowerCase(java.util.Locale.ROOT);
                if (!normalized.equals("syn") && !normalized.equals("ack")
                        && !normalized.equals("fin") && !normalized.equals("null")
                        && !normalized.equals("xmas")) {
                    throw new IllegalArgumentException("technique must be syn, ack, fin, null or xmas");
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--scan-type", normalized);
            }
            case "5": {
                String target = ask(input, "Target or CIDR", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--discover");
            }
            case "6": {
                String target = ask(input, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(input, "Ports", DEFAULT_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--service-detection", "--banner-grab");
            }
            case "7": {
                String target = ask(input, "Target", DEFAULT_TARGET);
                if (target == null) {
                    return Integer.MIN_VALUE;
                }
                String ports = ask(input, "Ports", DEFAULT_PORTS);
                if (ports == null) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("scan", "--target", target, "--ports", ports,
                        "--service-detection", "--banner-grab", "--verbose");
            }
            case "8":
                return dispatch("history");
            case "9": {
                String first = ask(input, "First scan id", "");
                String second = ask(input, "Second scan id", "");
                if (first == null || second == null || first.isBlank() || second.isBlank()) {
                    return Integer.MIN_VALUE;
                }
                return dispatch("compare", "--first", first.trim(), "--second", second.trim());
            }
            case "10": {
                String scanId = ask(input, "Scan id", "");
                if (scanId == null || scanId.isBlank()) {
                    return Integer.MIN_VALUE;
                }
                String format = ask(input, "Format (txt/csv/json/xml/grepable)", "json");
                if (format == null) {
                    return Integer.MIN_VALUE;
                }
                String output = ask(input, "Output path (blank for default)", "");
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
            case "12", "13": {
                String interfaceName = ask(input, "Interface (blank for automatic)", "");
                if (interfaceName == null) {
                    return Integer.MIN_VALUE;
                }
                List<String> argv = new ArrayList<>(List.of("scan", "--discover",
                        "--multicast", choice.equals("12") ? "mdns" : "ssdp"));
                if (!interfaceName.isBlank()) {
                    argv.add("--interface");
                    argv.add(interfaceName.trim());
                }
                return dispatcher.apply(argv.toArray(new String[0]));
            }
            default:
                throw new IllegalArgumentException("unknown selection: " + choice);
        }
    }

    private int dispatch(String... argv) {
        return dispatcher.apply(argv);
    }

    private String ask(MenuInput input, String label, String fallback) {
        String prompt = fallback == null || fallback.isEmpty()
                ? label + ": " : label + " [" + fallback + "]: ";
        String value;
        try {
            value = input.readLine(prompt).trim();
        } catch (MenuInputException e) {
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
