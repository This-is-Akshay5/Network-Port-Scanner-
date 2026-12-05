package com.nps.exceptions;

public class ResolutionException extends NpsException {

    public ResolutionException(String message) {
        super(message, 2);
    }

    public ResolutionException(String message, Throwable cause) {
        super(message, cause);
    }
}
