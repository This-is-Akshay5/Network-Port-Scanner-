package com.nps.reporting.export;

import com.nps.reporting.ReportData;

import java.io.IOException;
import java.nio.file.Path;

/** Writes a report in one stable, documented format. */
public interface Exporter {

    /** Canonical format identifier, e.g. {@code json}. */
    String format();

    /** File extension without a dot. */
    String extension();

    void write(ReportData data, Path destination) throws IOException;
}
