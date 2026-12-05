package com.nps.cli;

import com.nps.cli.commands.CommandContext;
import com.nps.cli.commands.CompareCommand;
import com.nps.cli.commands.ConfigCommand;
import com.nps.cli.commands.DeleteCommand;
import com.nps.cli.commands.DoctorCommand;
import com.nps.cli.commands.ExportCommand;
import com.nps.cli.commands.HistoryCommand;
import com.nps.cli.commands.ResumeCommand;
import com.nps.cli.commands.ScanCommand;
import com.nps.config.AppConfig;
import com.nps.config.ConfigStore;
import com.nps.config.PlatformInfo;
import com.nps.exceptions.CapabilityException;
import com.nps.exceptions.NpsException;
import com.nps.exceptions.UsageException;
import com.nps.network.DnsResolver;
import com.nps.reporting.export.ExportManager;
import com.nps.scanner.ScanControl;
import com.nps.storage.Database;
import com.nps.storage.ScanRepository;

import java.io.PrintStream;
import java.util.Locale;

/** Application entry point logic; returns process exit codes instead of exiting. */
public final class NpsApplication {

    private final PrintStream out;
    private final PrintStream err;

    public NpsApplication() {
        this(System.out, System.err);
    }

    public NpsApplication(PrintStream out, PrintStream err) {
        this.out = out;
        this.err = err;
    }

    public int execute(String[] argv) {
        CliArgs args;
        try {
            args = CliArgs.parse(argv);
        } catch (UsageException e) {
            err.println("error: " + e.getMessage());
            return e.exitCode();
        }

        String command = args.command();
        Ansi ansi = Ansi.detect(args.value("color").orElse(null));
        if (args.flag("version") || command.equals("version")) {
            out.println(HelpText.version());
            return 0;
        }
        if (args.flag("help") || command.equals("help")) {
            out.println(HelpText.main(ansi));
            return 0;
        }

        PlatformInfo platform = PlatformInfo.current();
        ConfigStore store = new ConfigStore(platform.configPath());
        AppConfig config;
        try {
            config = store.load();
        } catch (NpsException e) {
            if (!command.equals("doctor")) {
                err.println("error: " + e.getMessage());
                return e.exitCode();
            }
            out.println(ansi.yellow("! ") + e.getMessage());
            config = AppConfig.defaults();
        }

        ansi = Ansi.detect(args.value("color").orElse(config.colorMode()));
        configureLogging(args.value("log-level").orElse(config.logLevel()));

        try {
            if (command.equals("config")) {
                return new ConfigCommand(store, ansi, out).run(args);
            }
            if (command.equals("doctor")) {
                return new DoctorCommand(platform, store, ansi, out).run(args);
            }
            if (command.equals("interactive")) {
                return new InteractiveMenu(ansi, out, err, this::execute).run();
            }
            return withDatabase(platform, config, ansi, store, args);
        } catch (UsageException e) {
            err.println("error: " + e.getMessage());
            return e.exitCode();
        } catch (CapabilityException e) {
            err.println(ansi.red("error: ") + e.getMessage());
            if (!e.prerequisite().isBlank()) {
                for (String line : e.prerequisite().split("\n")) {
                    err.println(ansi.dim("  " + line));
                }
            }
            return e.exitCode();
        } catch (NpsException e) {
            err.println(ansi.red("error: ") + e.getMessage());
            return e.exitCode();
        } catch (RuntimeException e) {
            err.println(ansi.red("error: ") + "internal failure: "
                    + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()));
            if (Boolean.getBoolean("nps.debug")) {
                e.printStackTrace(err);
            }
            return 1;
        }
    }

    private int withDatabase(PlatformInfo platform, AppConfig config, Ansi ansi, ConfigStore store,
                              CliArgs args) {
        Database database;
        try {
            database = new Database(config.databasePath());
            database.migrate();
        } catch (NpsException e) {
            err.println(ansi.red("error: ") + e.getMessage());
            err.println(ansi.dim("  hint: set NPS_HOME to a writable directory for scan data"));
            return 1;
        }
        try (database) {
            ScanRepository repository = new ScanRepository(database);
            ExportManager exportManager = new ExportManager();
            DnsResolver resolver = new DnsResolver(config.dnsTimeoutMs());
            ScanControl control = new ScanControl();
            Thread hook = new Thread(() -> {
                control.cancel();
                // Records the interrupted terminal state and releases the lease
                // before the JVM exits, so no scan stays RUNNING forever.
                try {
                    repository.close();
                } catch (RuntimeException ignored) {
                    // Shutdown must proceed even if the final write fails.
                }
            }, "nps-shutdown");
            Runtime.getRuntime().addShutdownHook(hook);
            try {
                CommandContext context = new CommandContext(platform, store, ansi, out, err, resolver,
                        repository, exportManager, control);
                return switch (args.command()) {
                    case "scan" -> new ScanCommand(context).run(args);
                    case "resume" -> new ResumeCommand(context).run(args);
                    case "history" -> new HistoryCommand(context).run(args);
                    case "compare" -> new CompareCommand(context).run(args);
                    case "export" -> new ExportCommand(context).run(args);
                    case "delete" -> new DeleteCommand(context).run(args);
                    default -> {
                        out.println(HelpText.main(ansi));
                        yield 0;
                    }
                };
            } finally {
                try {
                    Runtime.getRuntime().removeShutdownHook(hook);
                } catch (IllegalStateException ignored) {
                    // JVM is already shutting down.
                }
                try {
                    resolver.close();
                } catch (RuntimeException ignored) {
                    // DNS pool shutdown is best effort.
                }
            }
        }
    }

    private static void configureLogging(String level) {
        String normalized = level == null ? "warn" : level.trim().toLowerCase(Locale.ROOT);
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", normalized);
        System.setProperty("org.slf4j.simpleLogger.showDateTime", "false");
        System.setProperty("org.slf4j.simpleLogger.showThreadName", "false");
        System.setProperty("org.slf4j.simpleLogger.showShortLogName", "true");
        System.setProperty("org.slf4j.simpleLogger.logFile", "System.err");
    }
}
