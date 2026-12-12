package com.nps.support;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;

/** Deterministic local servers for integration tests. No external network is used. */
public final class TestServers {

    private TestServers() {
    }

    public static int freeTcpPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    /** Server that writes fixed bytes on connect, on a specific port. */
    public static ServerSocket responseServer(int port, byte[] response) throws IOException {
        ServerSocket server = new ServerSocket(port, 50, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    socket.getOutputStream().write(response);
                    socket.getOutputStream().flush();
                } catch (IOException e) {
                    return;
                }
            }
        }, "test-response-server");
        thread.setDaemon(true);
        thread.start();
        return server;
    }

    /** Server that accepts connections and writes a fixed banner. */
    public static ServerSocket bannerServer(String banner) throws IOException {
        return bannerServer(0, banner);
    }

    public static ServerSocket bannerServer(int port, String banner) throws IOException {
        ServerSocket server = new ServerSocket(port, 50, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    socket.getOutputStream().write(banner.getBytes(StandardCharsets.US_ASCII));
                    socket.getOutputStream().flush();
                } catch (IOException e) {
                    return;
                }
            }
        }, "test-banner-server");
        thread.setDaemon(true);
        thread.start();
        return server;
    }

    /** A deterministic per-connection protocol script for detection tests. */
    public interface Script {
        void handle(Socket socket) throws IOException;
    }

    /**
     * Server that runs a fixed script for every accepted connection. Used to
     * emulate protocol greetings and request/response exchanges without any
     * external network access.
     */
    public static ServerSocket scriptServer(int port, Script script) throws IOException {
        ServerSocket server = new ServerSocket(port, 50, InetAddress.getLoopbackAddress());
        var sessions = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor();
        Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try {
                    Socket socket = server.accept();
                    // Each exchange runs on its own thread: a detector may open an
                    // idle connection first, and a serialized fixture would then
                    // never answer the follow-up request.
                    sessions.execute(() -> {
                        try (socket) {
                            socket.setSoTimeout(2_000);
                            script.handle(socket);
                        } catch (IOException e) {
                            // A single failed exchange must not stop the fixture.
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        }, "test-script-server");
        thread.setDaemon(true);
        thread.start();
        return server;
    }

    /** Reads and discards up to {@code length} bytes of a request. */
    public static byte[] readFully(Socket socket, int length) throws IOException {
        byte[] data = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = socket.getInputStream().read(data, offset, length - offset);
            if (read < 0) {
                break;
            }
            offset += read;
        }
        return offset == length ? data : java.util.Arrays.copyOf(data, offset);
    }

    /** Server that accepts connections and never sends anything. */
    public static ServerSocket silentServer() throws IOException {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    try {
                        Thread.sleep(5_000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                } catch (IOException e) {
                    return;
                }
            }
        }, "test-silent-server");
        thread.setDaemon(true);
        thread.start();
        return server;
    }

    /**
     * Minimal HTTP server that answers HEAD requests with a Server header.
     *
     * <p>The default executor processes every exchange serially on the
     * dispatcher thread. A generic banner probe first opens an idle
     * connection, so that connection would occupy a serialized server and the
     * follow-up HEAD exchange could start only after the idle socket timed
     * out (observed as a Windows CI flake). Serve exchanges concurrently,
     * like a real HTTP server, with one virtual thread per exchange.
     */
    public static com.sun.net.httpserver.HttpServer httpServer(String serverHeader) throws IOException {
        com.sun.net.httpserver.HttpServer server =
                com.sun.net.httpserver.HttpServer.create(
                        new java.net.InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/", exchange -> {
            exchange.getResponseHeaders().set("Server", serverHeader);
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        return server;
    }

    public static DatagramSocket udpEchoServer() throws IOException {
        DatagramSocket socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(() -> {
            byte[] buffer = new byte[2048];
            while (!socket.isClosed()) {
                try {
                    DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                    socket.receive(packet);
                    socket.send(new DatagramPacket("NPS-ECHO".getBytes(StandardCharsets.US_ASCII),
                            "NPS-ECHO".length(), packet.getAddress(), packet.getPort()));
                } catch (IOException e) {
                    return;
                }
            }
        }, "test-udp-echo");
        thread.setDaemon(true);
        thread.start();
        return socket;
    }

    public static DatagramSocket silentUdpServer() throws IOException {
        DatagramSocket socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(() -> {
            byte[] buffer = new byte[2048];
            while (!socket.isClosed()) {
                try {
                    socket.receive(new DatagramPacket(buffer, buffer.length));
                } catch (IOException e) {
                    return;
                }
            }
        }, "test-udp-silent");
        thread.setDaemon(true);
        thread.start();
        return socket;
    }

    public static SSLServerSocket tlsServer(Path keystore, char[] password) throws Exception {
        return tlsServer(keystore, password, 0);
    }

    public static SSLServerSocket tlsServer(Path keystore, char[] password, int port)
            throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) {
            store.load(in, password);
        }
        KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        factory.init(store, password);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(factory.getKeyManagers(), null, null);
        SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(port, 50, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    InputStream in = socket.getInputStream();
                    byte[] request = new byte[1024];
                    socket.setSoTimeout(300);
                    try {
                        in.read(request);
                    } catch (IOException ignored) {
                        // The probe may close first; the TLS session is already established.
                    }
                    OutputStream out = socket.getOutputStream();
                    out.write(("HTTP/1.0 200 OK\r\nServer: nginx/1.25.3\r\nContent-Length: 0\r\n\r\n")
                            .getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } catch (IOException e) {
                    // Continue accepting until the test closes the server.
                }
            }
        }, "test-tls-server");
        thread.setDaemon(true);
        thread.start();
        return server;
    }

    /** Server that speaks a fixed single-line protocol (e.g. Redis PING). */
    public static ServerSocket lineServer(String expectedPrefix, String response) throws IOException {
        return lineServer(expectedPrefix, response, 0);
    }

    public static ServerSocket lineServer(String expectedPrefix, String response, int port)
            throws IOException {
        ServerSocket server = new ServerSocket(port, 50, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    socket.setSoTimeout(1000);
                    byte[] buffer = new byte[64];
                    int read = socket.getInputStream().read(buffer);
                    String request = read > 0
                            ? new String(buffer, 0, read, StandardCharsets.US_ASCII) : "";
                    if (request.startsWith(expectedPrefix)) {
                        socket.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
                        socket.getOutputStream().flush();
                    }
                } catch (IOException e) {
                    // keep accepting
                }
            }
        }, "test-line-server");
        thread.setDaemon(true);
        thread.start();
        return server;
    }
}
