package com.nps.cli.commands;

import com.nps.cli.CliArgs;
import com.nps.exceptions.UsageException;

/** {@code nps delete}: permanently remove a stored scan. Requires --yes. */
public final class DeleteCommand {

    private final CommandContext context;

    public DeleteCommand(CommandContext context) {
        this.context = context;
    }

    public int run(CliArgs args) {
        args.allowOnly("scan-id", "yes", "color", "log-level");
        long scanId = args.longValue("scan-id", -1L);
        if (scanId <= 0) {
            throw new UsageException("--scan-id is required");
        }
        if (!args.flag("yes")) {
            throw new UsageException("deleting scan " + scanId
                    + " is permanent; add --yes to confirm");
        }
        boolean deleted = context.repository().delete(scanId);
        if (!deleted) {
            throw new UsageException("scan " + scanId + " was not found");
        }
        context.out().println("deleted scan #" + scanId);
        return 0;
    }
}
