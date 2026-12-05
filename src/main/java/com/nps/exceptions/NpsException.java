package com.nps.exceptions;

/** Base class for expected, user-facing NPS failures. */
public class NpsException extends RuntimeException {

    private final int exitCode;

    public NpsException(String message) {
        this(message, 1);
    }

    public NpsException(String message, int exitCode) {
        super(message);
        this.exitCode = exitCode;
    }

    public NpsException(String message, Throwable cause) {
        super(message, cause);
        this.exitCode = 1;
    }

    public int exitCode() {
        return exitCode;
    }
}
