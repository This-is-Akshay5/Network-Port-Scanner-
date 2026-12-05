package com.nps.exceptions;

/**
 * A requested capability is unavailable (missing libpcap/Npcap, missing
 * privileges, unsupported platform path). Never used to silently downgrade.
 */
public class CapabilityException extends NpsException {

    private final String prerequisite;

    public CapabilityException(String message, String prerequisite) {
        super(message, 3);
        this.prerequisite = prerequisite == null ? "" : prerequisite;
    }

    public String prerequisite() {
        return prerequisite;
    }
}
