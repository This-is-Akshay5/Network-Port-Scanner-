package com.nps.detection;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HostnameMatcherTest {

    @Test
    void exactNamesMatchCaseInsensitively() {
        assertTrue(HostnameMatcher.matchesPattern("example.com", "example.com"));
        assertTrue(HostnameMatcher.matchesPattern("Example.COM", "example.com"));
        assertTrue(HostnameMatcher.matchesPattern("example.com.", "example.com"));
        assertFalse(HostnameMatcher.matchesPattern("www.example.com", "example.com"));
    }

    @Test
    void wildcardCoversExactlyOneLabel() {
        assertTrue(HostnameMatcher.matchesPattern("www.example.com", "*.example.com"));
        assertFalse(HostnameMatcher.matchesPattern("example.com", "*.example.com"));
        assertFalse(HostnameMatcher.matchesPattern("a.b.example.com", "*.example.com"));
        assertFalse(HostnameMatcher.matchesPattern("www.example.org", "*.example.com"));
    }

    @Test
    void emptyInputsNeverMatch() {
        assertFalse(HostnameMatcher.matchesPattern("", "example.com"));
        assertFalse(HostnameMatcher.matchesPattern("example.com", ""));
        assertFalse(HostnameMatcher.matchesPattern(null, "example.com"));
        assertFalse(HostnameMatcher.matchesPattern("example.com", null));
    }

    @Test
    void ipLiteralsAreRecognised() {
        assertTrue(HostnameMatcher.looksLikeIp("127.0.0.1"));
        assertTrue(HostnameMatcher.looksLikeIp("2001:db8::1"));
        assertFalse(HostnameMatcher.looksLikeIp("example.com"));
        assertFalse(HostnameMatcher.looksLikeIp("localhost"));
    }
}
