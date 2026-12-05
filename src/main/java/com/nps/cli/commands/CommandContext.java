package com.nps.cli.commands;

import com.nps.cli.Ansi;
import com.nps.config.ConfigStore;
import com.nps.config.PlatformInfo;
import com.nps.network.DnsResolver;
import com.nps.reporting.export.ExportManager;
import com.nps.scanner.ScanControl;
import com.nps.storage.ScanRepository;

import java.io.PrintStream;

/** Dependencies shared by CLI commands. */
public record CommandContext(PlatformInfo platform, ConfigStore configStore, Ansi ansi,
                             PrintStream out, PrintStream err, DnsResolver resolver,
                             ScanRepository repository, ExportManager exportManager,
                             ScanControl control) {
}
