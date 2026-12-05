package com.nps.models;

import java.util.Objects;

/**
 * A local security observation. Findings describe configuration exposure that was
 * directly observed; no CVE identifiers are invented and nothing is exploited.
 */
public record Finding(String id, Severity severity, String title, Target target, int port,
                      String service, String evidence, String explanation,
                      Confidence confidence, String remediation) {

    public Finding {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(title, "title");
        Objects.requireNonNull(target, "target");
        service = service == null ? "unknown" : service;
        evidence = evidence == null ? "" : evidence;
        explanation = explanation == null ? "" : explanation;
        confidence = confidence == null ? Confidence.MEDIUM : confidence;
        remediation = remediation == null ? "" : remediation;
    }

    public AddressFamily family() {
        return target.family();
    }
}
