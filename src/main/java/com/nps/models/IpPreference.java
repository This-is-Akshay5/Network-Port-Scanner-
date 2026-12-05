package com.nps.models;

public enum IpPreference {
    AUTO("auto"),
    IPV4("ipv4"),
    IPV6("ipv6");

    private final String id;

    IpPreference(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }

    public boolean accepts(AddressFamily family) {
        return switch (this) {
            case AUTO -> true;
            case IPV4 -> family == AddressFamily.IPV4;
            case IPV6 -> family == AddressFamily.IPV6;
        };
    }
}
