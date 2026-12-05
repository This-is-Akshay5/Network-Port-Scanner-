package com.nps.cli.commands;

import com.nps.cli.CliArgs;
import com.nps.exceptions.UsageException;
import com.nps.storage.ScanComparison;

/** {@code nps compare}: diff two stored scans. */
public final class CompareCommand {

    private final CommandContext context;

    public CompareCommand(CommandContext context) {
        this.context = context;
    }

    public int run(CliArgs args) {
        args.allowOnly("first", "second", "color", "log-level");
        long first = args.longValue("first", -1L);
        long second = args.longValue("second", -1L);
        if (first <= 0 || second <= 0) {
            throw new UsageException("--first and --second are required");
        }
        if (first == second) {
            throw new UsageException("--first and --second must be different scans");
        }
        context.repository().scan(first).orElseThrow(() ->
                new UsageException("scan " + first + " was not found"));
        context.repository().scan(second).orElseThrow(() ->
                new UsageException("scan " + second + " was not found"));

        ScanComparison comparison = context.repository().compare(first, second);
        var out = context.out();
        var ansi = context.ansi();
        out.println(ansi.bold("Compare scan #" + first + " -> #" + second));
        out.println(comparison.summary());
        printSection(out, ansi, "Newly open", comparison.newlyOpen(), ansi.green("+"));
        printSection(out, ansi, "No longer open", comparison.noLongerOpen(), ansi.red("-"));
        printSection(out, ansi, "Other state changes", comparison.stateChanges(), ansi.yellow("~"));
        printSection(out, ansi, "Newly observed (not examined before)", comparison.newlyObserved(),
                ansi.cyan("+"));
        printSection(out, ansi, "No longer observed (not examined now)",
                comparison.noLongerObserved(), ansi.cyan("-"));
        printSection(out, ansi, "Not comparable", comparison.notComparable(), ansi.dim("?"));
        printSection(out, ansi, "Configuration differences (port states still comparable)",
                comparison.configurationNotes(), ansi.dim("~"));
        if (!comparison.errors().isEmpty()) {
            printSection(out, ansi, "Comparison notes and errors", comparison.errors(), ansi.red("!"));
        }
        return 0;
    }

    private void printSection(java.io.PrintStream out, com.nps.cli.Ansi ansi, String title,
                              java.util.List<String> lines, String bullet) {
        if (lines.isEmpty()) {
            return;
        }
        out.println();
        out.println(ansi.bold(title));
        for (String line : lines) {
            out.println("  " + bullet + " " + line);
        }
    }
}
