package com.nps.cli.commands;

import com.nps.cli.CliArgs;
import com.nps.cli.TerminalOutput;
import com.nps.models.ScanRecord;

import java.util.ArrayList;
import java.util.List;

/** {@code nps history}: list stored scans. */
public final class HistoryCommand {

    private final CommandContext context;

    public HistoryCommand(CommandContext context) {
        this.context = context;
    }

    public int run(CliArgs args) {
        args.allowOnly("limit", "color", "log-level");
        int limit = args.intValue("limit", 20);
        if (limit < 1) {
            throw new com.nps.exceptions.UsageException("--limit must be at least 1");
        }
        List<ScanRecord> records = context.repository().history(limit);
        if (records.isEmpty()) {
            context.out().println("No scans yet. Run: nps scan --target 127.0.0.1 --ports common");
            return 0;
        }
        List<List<String>> rows = new ArrayList<>();
        for (ScanRecord record : records) {
            rows.add(TerminalOutput.cells(
                    Long.toString(record.id()),
                    record.startedAt().toString(),
                    record.status().label(),
                    record.techniqueText() + "/" + record.protocol(),
                    Integer.toString(record.totalTargets()),
                    Integer.toString(record.totalPorts()),
                    Long.toString(record.openPorts()),
                    Long.toString(record.closedPorts()),
                    record.durationText()));
        }
        context.out().println(TerminalOutput.table(
                List.of("ID", "STARTED", "STATUS", "SCAN TYPE", "TARGETS", "PORTS", "OPEN",
                        "CLOSED", "DURATION"), rows, context.ansi()));
        context.out().println(context.ansi().dim(
                "nps export --scan-id <id> --format json   |   nps resume --scan-id <id>"));
        return 0;
    }
}
