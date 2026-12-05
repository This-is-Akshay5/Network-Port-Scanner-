package com.nps.exceptions;

/** Invalid command line usage. Exit code 2 follows common CLI conventions. */
public class UsageException extends NpsException {

    public UsageException(String message) {
        super(message, 2);
    }
}
