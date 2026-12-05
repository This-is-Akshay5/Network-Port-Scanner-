package com.nps.cli;

import java.util.regex.Pattern;

/**
 * Centralised safe rendering of untrusted, network-derived text.
 *
 * <p>Service banners, versions, evidence, host names and protocol replies come
 * from remote peers and can contain terminal control sequences. Writing them
 * unchanged lets a target move the cursor, clear the screen, change the title or
 * reorder a line (ANSI CSI/OSC, BEL, backspace, bidi controls). Every such
 * string is passed through here before it reaches a terminal.
 *
 * <p>Only NPS's own ANSI styling is applied after this sanitisation, so the
 * program's colours are preserved while target-controlled escapes are removed.
 */
public final class TerminalText {

    /** Upper bound for a single displayed remote string. */
    public static final int MAX_LENGTH = 512;

    private static final Pattern CSI = Pattern.compile("\\x1B\\[[0-?]*[ -/]*[@-~]");
    private static final Pattern OSC =
            Pattern.compile("\\x1B\\][^\\x07\\x1B]*(?:\\x07|\\x1B\\\\)?");
    private static final Pattern ESCAPE = Pattern.compile("\\x1B[ -/]*[@-_]?");

    private TerminalText() {
    }

    /** Sanitises a possibly multi-line string, keeping line breaks. */
    public static String safe(String value) {
        return safe(value, MAX_LENGTH);
    }

    /** Sanitises and bounds a possibly multi-line string. */
    public static String safe(String value, int maxLength) {
        if (value == null || value.isEmpty() || maxLength <= 0) {
            return "";
        }
        String cleaned = strip(value);
        cleaned = cleaned.replace("\r\n", "\n").replace('\r', '\n');
        cleaned = cleaned.replaceAll("\n{3,}", "\n\n");
        return bound(cleaned.strip(), maxLength);
    }

    /** Sanitises a value into one line for tables, warnings and headers. */
    public static String singleLine(String value) {
        return singleLine(value, MAX_LENGTH);
    }

    public static String singleLine(String value, int maxLength) {
        if (value == null || value.isEmpty() || maxLength <= 0) {
            return "";
        }
        String cleaned = strip(value).replaceAll("\\s+", " ").strip();
        return bound(cleaned, maxLength);
    }

    /** Removes C0/C1 controls, escape sequences and bidi controls. */
    private static String strip(String value) {
        String cleaned = CSI.matcher(value).replaceAll("");
        cleaned = OSC.matcher(cleaned).replaceAll("");
        cleaned = ESCAPE.matcher(cleaned).replaceAll("");
        StringBuilder sb = new StringBuilder(cleaned.length());
        for (int i = 0; i < cleaned.length(); i++) {
            char c = cleaned.charAt(i);
            boolean keep = switch (c) {
                case '\n' -> true;
                case '\t' -> false;
                default -> c >= 0x20 && c != 0x7F && !(c >= 0x80 && c <= 0x9F);
            };
            if (keep) {
                sb.append(c);
            } else if (c == '\t') {
                sb.append(' ');
            }
        }
        return removeBidi(sb.toString());
    }

    private static String removeBidi(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean bidi = (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069)
                    || c == 0x200E || c == 0x200F || c == 0x061C;
            if (!bidi) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String bound(String value, int maxLength) {
        if (value.length() <= maxLength) {
            return value;
        }
        int limit = Math.max(1, maxLength - 3);
        return value.substring(0, limit) + "...";
    }
}
