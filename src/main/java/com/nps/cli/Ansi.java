package com.nps.cli;

import java.util.Locale;

/** ANSI styling that degrades to plain text when the terminal cannot handle it. */
public final class Ansi {

    private static final String RESET = "\u001B[0m";

    private final boolean enabled;

    public Ansi(boolean enabled) {
        this.enabled = enabled;
    }

    public static Ansi detect(String mode) {
        String normalized = mode == null ? "auto" : mode.trim().toLowerCase(Locale.ROOT);
        if (normalized.equals("always")) {
            return new Ansi(true);
        }
        if (normalized.equals("never")) {
            return new Ansi(false);
        }
        if (System.getenv("NO_COLOR") != null) {
            return new Ansi(false);
        }
        String term = System.getenv("TERM");
        if (term != null && term.equalsIgnoreCase("dumb")) {
            return new Ansi(false);
        }
        boolean console = System.console() != null;
        return new Ansi(console && !Boolean.getBoolean("nps.noColor"));
    }

    public boolean enabled() {
        return enabled;
    }

    public String bold(String text) {
        return wrap("1", text);
    }

    public String dim(String text) {
        return wrap("2", text);
    }

    public String red(String text) {
        return wrap("31", text);
    }

    public String green(String text) {
        return wrap("32", text);
    }

    public String yellow(String text) {
        return wrap("33", text);
    }

    public String blue(String text) {
        return wrap("34", text);
    }

    public String magenta(String text) {
        return wrap("35", text);
    }

    public String cyan(String text) {
        return wrap("36", text);
    }

    public String gray(String text) {
        return wrap("90", text);
    }

    private String wrap(String code, String text) {
        if (!enabled || text == null || text.isEmpty()) {
            return text == null ? "" : text;
        }
        return "\u001B[" + code + "m" + text + RESET;
    }
}
