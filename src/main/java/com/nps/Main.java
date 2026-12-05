package com.nps;

import com.nps.cli.NpsApplication;

/** Process entry point. All logic lives in the CLI layer. */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) {
        int exitCode = new NpsApplication().execute(args);
        System.exit(exitCode);
    }
}
