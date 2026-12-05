package com.nps.cli.commands;

import com.nps.cli.CliArgs;
import com.nps.exceptions.UsageException;
import com.nps.models.ResultFilter;
import com.nps.reporting.ReportData;
import com.nps.reporting.export.ExportManager;

import java.nio.file.Path;

/** {@code nps export}: write a stored scan to a report file. */
public final class ExportCommand {

    private final CommandContext context;

    public ExportCommand(CommandContext context) {
        this.context = context;
    }

    public int run(CliArgs args) {
        args.allowOnly("scan-id", "format", "output", "overwrite", "open-only", "state",
                "service", "severity", "host", "port-range", "color", "log-level");
        long scanId = args.longValue("scan-id", -1L);
        if (scanId <= 0) {
            throw new UsageException("--scan-id is required");
        }
        String format = args.value("format").orElseThrow(() ->
                new UsageException("--format is required (available: "
                        + String.join(", ", ExportManager.formats()) + ")"));
        ResultFilter filter = Filters.fromArgs(args);
        ReportData data = ReportData.load(context.repository(), scanId, filter);
        Path path = context.exportManager().export(data, format,
                context.configStore().load().outputDirectory(), args.value("output").orElse(null),
                args.flag("overwrite"));
        context.out().println(context.ansi().green("report written") + ": " + path);
        context.out().println(context.ansi().dim(data.results().size() + " result(s), "
                + data.findings().size() + " finding(s)"));
        return 0;
    }
}
