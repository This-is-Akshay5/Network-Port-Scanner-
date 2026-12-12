package com.nps.network;

import com.nps.exceptions.ResolutionException;
import com.nps.models.AddressFamily;
import com.nps.models.IpPreference;
import com.nps.models.Target;

import java.io.BufferedReader;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses target specifications into fully resolved {@link Target} instances.
 *
 * <p>Supported forms: IPv4 and IPv6 literals (including an IPv6 zone such as
 * {@code fe80::1%en0}), hostnames, comma separated lists, IPv4 ranges,
 * IPv4/IPv6 CIDR blocks and hostlist files.
 *
 * <p>Expansion is explicitly bounded: a target limit is enforced while addresses
 * are produced, so an oversized specification produces an error instead of a
 * partially accepted scan.
 */
public final class TargetParser {

    /** Refuse prefixes broader than this even when the target limit would allow it. */
    public static final int MIN_IPV4_PREFIX = 8;
    public static final int MIN_IPV6_PREFIX = 48;

    /** Hard ceiling for --max-targets, to bound memory usage. */
    public static final int MAX_TARGET_LIMIT = 1_000_000;

    private static final long MAX_HOSTLIST_BYTES = 10L * 1024 * 1024;
    private static final int MAX_HOSTLIST_LINES = 200_000;
    private static final int MAX_LINE_LENGTH = 4096;
    private static final int MAX_IPV4_RANGE = 65_536;

    private static final Pattern IPV4 = Pattern.compile("^(\\d{1,3}(?:\\.\\d{1,3}){3})$");
    private static final Pattern IPV4_RANGE =
            Pattern.compile("^(\\d{1,3}(?:\\.\\d{1,3}){3})\\s*-\\s*(\\d{1,3}(?:\\.\\d{1,3}){3})$");
    private static final Pattern IPV4_SHORT_RANGE =
            Pattern.compile("^(\\d{1,3}(?:\\.\\d{1,3}){3})\\s*-\\s*(\\d{1,3})$");
    private static final Pattern HOSTNAME = Pattern.compile(
            "^(?=.{1,253}\\.?$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\\.?$");

    private final DnsResolver resolver;

    public TargetParser(DnsResolver resolver) {
        this.resolver = resolver;
    }

    public record ParseResult(List<Target> targets, List<String> warnings, List<String> errors) {

        public ParseResult {
            targets = List.copyOf(targets);
            warnings = List.copyOf(warnings);
            errors = List.copyOf(errors);
        }

        public boolean ok() {
            return errors.isEmpty() && !targets.isEmpty();
        }

        public String summary() {
            StringBuilder sb = new StringBuilder();
            sb.append(targets.size()).append(" target(s)");
            if (!warnings.isEmpty()) {
                sb.append(", ").append(warnings.size()).append(" warning(s)");
            }
            if (!errors.isEmpty()) {
                sb.append(", ").append(errors.size()).append(" error(s)");
            }
            return sb.toString();
        }
    }

    /** Splits a comma separated target argument, preserving IPv6 literals. */
    public static List<String> splitSpecs(String raw) {
        List<String> out = new ArrayList<>();
        if (raw == null) {
            return out;
        }
        for (String token : raw.split(",", -1)) {
            String value = token.trim();
            if (!value.isEmpty()) {
                out.add(value);
            }
        }
        return out;
    }

    public ParseResult parse(List<String> specs, IpPreference preference, int maxTargets) {
        Map<String, Target> targets = new LinkedHashMap<>();
        List<String> warnings = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        if (maxTargets < 1 || maxTargets > MAX_TARGET_LIMIT) {
            errors.add("target limit must be between 1 and " + MAX_TARGET_LIMIT
                    + " (got " + maxTargets + ")");
            return new ParseResult(List.of(), warnings, errors);
        }

        for (int index = 0; index < specs.size(); index++) {
            if (targets.size() >= maxTargets) {
                errors.add("target limit of " + maxTargets + " reached; "
                        + (specs.size() - index) + " specification(s) were not expanded"
                        + " (narrow the range or raise --max-targets)");
                break;
            }
            parseSingle(specs.get(index), preference, maxTargets, targets, warnings, errors);
        }
        List<Target> ordered = new ArrayList<>(targets.values());
        if (ordered.isEmpty() && errors.isEmpty()) {
            errors.add("no valid targets supplied");
        }
        return new ParseResult(ordered, warnings, errors);
    }

    private void parseSingle(String rawSpec, IpPreference preference, int maxTargets,
                             Map<String, Target> targets, List<String> warnings, List<String> errors) {
        String spec = rawSpec == null ? "" : rawSpec.trim();
        if (spec.isEmpty()) {
            errors.add("empty target");
            return;
        }
        if (spec.length() > 512) {
            errors.add("target specification too long: " + abbrev(spec));
            return;
        }
        if (spec.contains("/")) {
            try {
                Cidr cidr = Cidr.parse(spec);
                if (cidr.family() == AddressFamily.IPV4 && cidr.prefixLength() < MIN_IPV4_PREFIX) {
                    errors.add("refusing to expand " + spec + ": IPv4 prefixes shorter than /"
                            + MIN_IPV4_PREFIX + " are considered unrestricted");
                    return;
                }
                if (cidr.family() == AddressFamily.IPV6 && cidr.prefixLength() < MIN_IPV6_PREFIX) {
                    errors.add("refusing to expand " + spec + ": IPv6 prefixes shorter than /"
                            + MIN_IPV6_PREFIX + " are considered unrestricted");
                    return;
                }
                if (!preference.accepts(cidr.family())) {
                    warnings.add("skipping " + spec + ": address family excluded by --"
                            + preference.id());
                    return;
                }
                int remaining = maxTargets - targets.size();
                List<InetAddress> addresses = cidr.expand(remaining);
                for (InetAddress address : addresses) {
                    if (!add(targets, new Target(address.getHostAddress(), null, address), maxTargets)) {
                        errors.add("target limit of " + maxTargets + " reached while expanding " + spec);
                        return;
                    }
                }
            } catch (IllegalArgumentException e) {
                errors.add(e.getMessage());
            }
            return;
        }

        Matcher range = IPV4_RANGE.matcher(spec);
        if (range.matches()) {
            expandIpv4Range(range.group(1), range.group(2), spec, preference, targets, maxTargets,
                    errors);
            return;
        }
        Matcher shortRange = IPV4_SHORT_RANGE.matcher(spec);
        if (shortRange.matches()) {
            String start = shortRange.group(1);
            int lastOctet;
            try {
                lastOctet = Integer.parseInt(shortRange.group(2));
            } catch (NumberFormatException e) {
                errors.add("invalid IPv4 range end: " + spec);
                return;
            }
            if (lastOctet > 255) {
                errors.add("invalid IPv4 range end: " + spec);
                return;
            }
            int dot = start.lastIndexOf('.');
            expandIpv4Range(start, start.substring(0, dot + 1) + lastOctet, spec, preference,
                    targets, maxTargets, errors);
            return;
        }

        if (spec.indexOf(':') >= 0) {
            if (!preference.accepts(AddressFamily.IPV6)) {
                warnings.add("skipping " + spec + ": IPv6 excluded by --" + preference.id());
                return;
            }
            try {
                InetAddress address = parseIpv6Target(spec);
                String original = spec.startsWith("[") && spec.endsWith("]")
                        ? spec.substring(1, spec.length() - 1) : spec;
                add(targets, new Target(original, null, address), maxTargets);
            } catch (IllegalArgumentException e) {
                errors.add(e.getMessage());
            }
            return;
        }

        if (IPV4.matcher(spec).matches()) {
            try {
                byte[] raw = Cidr.parseIpv4Literal(spec);
                if (!preference.accepts(AddressFamily.IPV4)) {
                    warnings.add("skipping " + spec + ": IPv4 excluded by --" + preference.id());
                    return;
                }
                add(targets, new Target(spec, null, InetAddress.getByAddress(raw)), maxTargets);
            } catch (IllegalArgumentException | UnknownHostException e) {
                errors.add(e.getMessage());
            }
            return;
        }

        // Numeric and dotted forms that are not four decimal octets are rejected.
        // InetAddress.getByName would otherwise accept noncanonical forms such as
        // "127.1" or the integer form "2130706433" through a name lookup.
        if (spec.chars().allMatch(c -> (c >= '0' && c <= '9') || c == '.')) {
            errors.add("invalid IPv4 address: " + abbrev(spec)
                    + " (four decimal octets are required)");
            return;
        }
        String asciiSpec = spec;
        if (spec.chars().anyMatch(c -> c > 0x7F && Character.isDigit(c))) {
            errors.add("invalid target syntax: " + abbrev(spec)
                    + " (non-ASCII digits are not accepted)");
            return;
        }
        if (spec.chars().anyMatch(c -> c > 0x7F)) {
            // Internationalized host names are converted with IDN before any
            // lookup; the original text is kept for display and storage.
            try {
                asciiSpec = java.net.IDN.toASCII(spec, java.net.IDN.ALLOW_UNASSIGNED);
            } catch (IllegalArgumentException e) {
                errors.add("invalid internationalized host name: " + abbrev(spec));
                return;
            }
        }
        if (!HOSTNAME.matcher(asciiSpec).matches()) {
            errors.add("invalid target syntax: " + abbrev(spec));
            return;
        }
        try {
            List<InetAddress> addresses = resolver.resolve(asciiSpec, preference);
            if (addresses.isEmpty()) {
                errors.add("host " + spec + " resolved to no addresses");
                return;
            }
            for (InetAddress address : addresses) {
                add(targets, new Target(spec, asciiSpec.toLowerCase(Locale.ROOT), address), maxTargets);
            }
        } catch (ResolutionException e) {
            errors.add(e.getMessage());
        }
    }

    /**
     * Parses an IPv6 literal, preserving a zone/scope identifier.
     *
     * <p>Link-local addresses are only usable with a scope. The scope may be an
     * interface name ({@code fe80::1%en0}) or a numeric interface index
     * ({@code fe80::1%5}). An unknown scope is an error rather than silently
     * dropping the identifier, which would make the scan target ambiguous.
     */
    static InetAddress parseIpv6Target(String spec) {
        if (spec == null || spec.isBlank()) {
            throw new IllegalArgumentException("empty IPv6 address");
        }
        String text = spec.trim();
        if (text.startsWith("[") && text.endsWith("]")) {
            text = text.substring(1, text.length() - 1);
        }
        int percent = text.indexOf('%');
        String addressPart = percent < 0 ? text : text.substring(0, percent);
        String scopePart = percent < 0 ? null : text.substring(percent + 1);
        byte[] raw = Cidr.parseIpv6Literal(addressPart);
        try {
            if (scopePart == null) {
                return InetAddress.getByAddress(raw);
            }
            if (scopePart.isEmpty() || scopePart.length() > 64
                    || scopePart.chars().anyMatch(Character::isWhitespace)) {
                throw new IllegalArgumentException("invalid IPv6 zone identifier in " + spec);
            }
            Integer scopeId = resolveScopeId(scopePart);
            if (scopeId == null) {
                throw new IllegalArgumentException("unknown IPv6 zone identifier '" + scopePart
                        + "' in " + spec + " (no interface with that name or index)");
            }
            return Inet6Address.getByAddress(null, raw, scopeId);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("invalid IPv6 address: " + spec);
        }
    }

    private static Integer resolveScopeId(String scope) {
        NetworkInterface nif = null;
        try {
            nif = NetworkInterface.getByName(scope);
        } catch (IOException | RuntimeException ignored) {
            // Fall through to numeric scope handling.
        }
        if (nif != null) {
            return nif.getIndex();
        }
        if (scope.chars().allMatch(Character::isDigit)) {
            try {
                int index = Integer.parseInt(scope);
                if (index > 0 && NetworkInterface.getByIndex(index) != null) {
                    return index;
                }
            } catch (Exception ignored) {
                return null;
            }
        }
        return null;
    }

    private void expandIpv4Range(String startText, String endText, String spec,
                                 IpPreference preference, Map<String, Target> targets,
                                 int maxTargets, List<String> errors) {
        try {
            if (!preference.accepts(AddressFamily.IPV4)) {
                errors.add("range " + spec + " is IPv4 but IPv6-only mode was requested");
                return;
            }
            byte[] start = Cidr.parseIpv4Literal(startText);
            byte[] end = Cidr.parseIpv4Literal(endText);
            long startValue = toLong(start);
            long endValue = toLong(end);
            if (endValue < startValue) {
                errors.add("invalid range (start exceeds end): " + spec);
                return;
            }
            long count = endValue - startValue + 1;
            if (count > MAX_IPV4_RANGE) {
                errors.add("range " + spec + " contains " + count
                        + " addresses; ranges are limited to " + MAX_IPV4_RANGE
                        + " (use CIDR with --max-targets)");
                return;
            }
            int remaining = maxTargets - targets.size();
            if (count > remaining) {
                errors.add("range " + spec + " contains " + count + " addresses which exceeds the"
                        + " remaining target limit of " + remaining
                        + "; narrow the range or raise --max-targets");
                return;
            }
            for (long value = startValue; value <= endValue; value++) {
                byte[] raw = fromLong(value);
                if (!add(targets, new Target(InetAddress.getByAddress(raw).getHostAddress(), null,
                        InetAddress.getByAddress(raw)), maxTargets)) {
                    errors.add("target limit of " + maxTargets + " reached while expanding " + spec);
                    return;
                }
            }
        } catch (IllegalArgumentException | UnknownHostException e) {
            errors.add(e.getMessage());
        }
    }

    /**
     * Parse a hostlist file. Invalid lines produce warnings instead of aborting,
     * because hostlists are frequently exported by other tools and may contain
     * partial data.
     */
    public ParseResult parseHostlist(Path path, IpPreference preference, int maxTargets) {
        List<String> specs = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        try {
            if (!Files.exists(path)) {
                errors.add("targets file not found: " + path);
                return new ParseResult(List.of(), warnings, errors);
            }
            if (!Files.isRegularFile(path)) {
                errors.add("targets file is not a regular file: " + path);
                return new ParseResult(List.of(), warnings, errors);
            }
            long size = Files.size(path);
            if (size > MAX_HOSTLIST_BYTES) {
                errors.add("targets file is too large (" + size + " bytes, limit "
                        + MAX_HOSTLIST_BYTES + ")");
                return new ParseResult(List.of(), warnings, errors);
            }
            int lineNumber = 0;
            try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
                String line;
                boolean first = true;
                while ((line = reader.readLine()) != null) {
                    lineNumber++;
                    if (lineNumber > MAX_HOSTLIST_LINES) {
                        errors.add("targets file exceeds " + MAX_HOSTLIST_LINES + " lines");
                        break;
                    }
                    if (first && line.startsWith("\uFEFF")) {
                        line = line.substring(1);
                        first = false;
                    }
                    String trimmed = stripComment(line).trim();
                    if (trimmed.isEmpty()) {
                        continue;
                    }
                    if (trimmed.length() > MAX_LINE_LENGTH) {
                        warnings.add("line " + lineNumber + " skipped: line too long");
                        continue;
                    }
                    specs.addAll(splitSpecs(trimmed));
                }
            }
            if (specs.isEmpty()) {
                errors.add("targets file contains no targets: " + path);
                return new ParseResult(List.of(), warnings, errors);
            }
            ParseResult parsed = parse(specs, preference, maxTargets);
            warnings.addAll(parsed.warnings());
            if (!parsed.errors().isEmpty()) {
                warnings.addAll(parsed.errors().stream()
                        .map(e -> "targets file entry rejected: " + e).toList());
            }
            if (parsed.targets().isEmpty()) {
                errors.add("targets file produced no valid targets: " + path);
            }
            return new ParseResult(parsed.targets(), warnings, errors);
        } catch (IOException e) {
            errors.add("cannot read targets file " + path + ": " + e.getMessage());
            return new ParseResult(List.of(), warnings, errors);
        }
    }

    private static String stripComment(String line) {
        int hash = line.indexOf('#');
        return hash >= 0 ? line.substring(0, hash) : line;
    }

    private static boolean add(Map<String, Target> targets, Target target, int maxTargets) {
        String key = target.address().getHostAddress();
        if (targets.containsKey(key)) {
            return true;
        }
        if (targets.size() >= maxTargets) {
            return false;
        }
        targets.put(key, target);
        return true;
    }

    private static long toLong(byte[] raw) {
        return ((long) (raw[0] & 0xff) << 24) | ((long) (raw[1] & 0xff) << 16)
                | ((long) (raw[2] & 0xff) << 8) | (raw[3] & 0xff);
    }

    private static byte[] fromLong(long value) {
        return new byte[]{
                (byte) ((value >>> 24) & 0xff),
                (byte) ((value >>> 16) & 0xff),
                (byte) ((value >>> 8) & 0xff),
                (byte) (value & 0xff)
        };
    }

    private static String abbrev(String value) {
        return value.length() <= 80 ? value : value.substring(0, 77) + "...";
    }
}
