package com.nps.support;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Deterministic TLS fixtures generated with the JDK's keytool.
 *
 * <p>Keystores are cached under {@code target/tls-fixtures}. If keytool is not
 * available the caller skips the test rather than silently passing.
 */
public final class TlsFixtures {

    public static final char[] PASSWORD = "changeit".toCharArray();

    private TlsFixtures() {
    }

    public static boolean available() {
        return Files.isExecutable(keytool());
    }

    public static Path keytool() {
        String home = System.getProperty("java.home");
        Path executable = Path.of(home, "bin", isWindows() ? "keytool.exe" : "keytool");
        if (Files.isExecutable(executable)) {
            return executable;
        }
        Path parent = Path.of(home).getParent();
        return parent == null ? executable : parent.resolve("bin").resolve(
                isWindows() ? "keytool.exe" : "keytool");
    }

    /**
     * Creates a self-signed keystore on first use.
     *
     * @param name          file name without extension
     * @param distinguishedName subject DN, for example {@code CN=localhost}
     * @param san           subject alternative names, for example {@code dns:localhost,ip:127.0.0.1}
     * @param validityDays  certificate lifetime in days
     * @param startDate     optional keytool -startdate value such as {@code -400d}
     */
    public static Path keystore(String name, String distinguishedName, String san,
                                int validityDays, String startDate)
            throws IOException, InterruptedException {
        Path directory = Path.of("target", "tls-fixtures");
        Files.createDirectories(directory);
        Path file = directory.resolve(name + ".p12");
        if (Files.exists(file)) {
            return file;
        }
        List<String> command = new ArrayList<>(List.of(
                keytool().toString(), "-genkeypair", "-alias", name,
                "-keyalg", "RSA", "-keysize", "2048",
                "-dname", distinguishedName,
                "-validity", Integer.toString(validityDays),
                "-storetype", "PKCS12",
                "-keystore", file.toString(),
                "-storepass", new String(PASSWORD),
                "-keypass", new String(PASSWORD)));
        if (san != null) {
            command.add("-ext");
            command.add("SAN=" + san);
        }
        if (startDate != null) {
            command.add("-startdate");
            command.add(startDate);
        }
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IOException("keytool timed out");
        }
        if (process.exitValue() != 0) {
            throw new IOException("keytool failed (" + process.exitValue() + "): " + output.trim());
        }
        return file;
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }
}
