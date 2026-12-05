package com.nps.cli;

import java.util.ArrayList;
import java.util.List;

/** ASCII table rendering used by history, compare and summary output. */
public final class TerminalOutput {

    private TerminalOutput() {
    }

    public static String table(List<String> headers, List<List<String>> rows, Ansi ansi) {
        int columns = headers.size();
        int[] widths = new int[columns];
        for (int i = 0; i < columns; i++) {
            widths[i] = headers.get(i).length();
        }
        for (List<String> row : rows) {
            for (int i = 0; i < columns && i < row.size(); i++) {
                widths[i] = Math.max(widths[i], width(row.get(i)));
            }
        }
        StringBuilder sb = new StringBuilder();
        appendRow(sb, headers, widths, ansi);
        sb.append(System.lineSeparator());
        for (int width : widths) {
            sb.append("-".repeat(Math.max(1, width))).append("  ");
        }
        sb.append(System.lineSeparator());
        for (List<String> row : rows) {
            appendRow(sb, row, widths, ansi);
            sb.append(System.lineSeparator());
        }
        return sb.toString();
    }

    public static String row(List<String> values, List<Integer> widths) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < values.size(); i++) {
            String value = width(values.get(i)) > widths.get(i)
                    ? truncate(values.get(i), widths.get(i)) : values.get(i);
            sb.append(pad(value, widths.get(i)));
            if (i < values.size() - 1) {
                sb.append("  ");
            }
        }
        return sb.toString();
    }

    private static void appendRow(StringBuilder sb, List<String> values, int[] widths, Ansi ansi) {
        for (int i = 0; i < widths.length; i++) {
            String value = i < values.size() && values.get(i) != null ? values.get(i) : "";
            value = truncate(value, widths[i]);
            sb.append(pad(value, widths[i]));
            if (i < widths.length - 1) {
                sb.append("  ");
            }
        }
    }

    public static String pad(String value, int width) {
        if (value == null) {
            return " ".repeat(width);
        }
        return value.length() >= width ? value : value + " ".repeat(width - value.length());
    }

    public static String truncate(String value, int width) {
        if (value == null) {
            return "";
        }
        String single = value.replace('\n', ' ').replace('\r', ' ').replace('\t', ' ').trim();
        if (single.length() <= width) {
            return single;
        }
        if (width <= 3) {
            return single.substring(0, Math.max(0, width));
        }
        return single.substring(0, width - 3) + "...";
    }

    public static int width(String value) {
        if (value == null) {
            return 0;
        }
        int width = 0;
        int current = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\n' || c == '\r') {
                width = Math.max(width, current);
                current = 0;
            } else {
                current++;
            }
        }
        return Math.max(width, current);
    }

    public static String kv(String label, String value) {
        return pad(label, 18) + ": " + value;
    }

    public static String rule(int width) {
        return "-".repeat(Math.max(8, Math.min(width, 110)));
    }

    public static String plural(long count, String singular, String plural) {
        return count + " " + (count == 1 ? singular : plural);
    }

    public static List<String> cells(String... values) {
        List<String> list = new ArrayList<>(values.length);
        for (String value : values) {
            list.add(value == null ? "" : value);
        }
        return list;
    }
}
