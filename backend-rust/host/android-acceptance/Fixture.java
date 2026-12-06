package com.smartvpn.acceptance;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

// Local VLESS test node. Only the single test destination receives a reply.
// All other destinations are closed locally.
final class Fixture implements AutoCloseable {
    final UUID id = UUID.randomUUID();
    final ServerSocket server = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
    volatile String nonce;
    volatile int allowedExitPort;
    final java.util.concurrent.atomic.AtomicInteger relayed = new java.util.concurrent.atomic.AtomicInteger();
    Fixture() throws IOException {
        new Thread(() -> {
            while (!server.isClosed()) {
                try {
                    Socket s = server.accept();
                    new Thread(() -> answer(s)).start();
                } catch (IOException e) {
                    break;
                }
            }
        }).start();
    }
    void answer(Socket socket) {
        try (Socket s = socket) {
            s.setSoTimeout(5000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            if (in.readUnsignedByte() != 0 || in.readLong() != id.getMostSignificantBits()
                || in.readLong() != id.getLeastSignificantBits())
                return;
            in.readFully(new byte[in.readUnsignedByte()]);
            if (in.readUnsignedByte() != 1)
                return;
            int port = in.readUnsignedShort();
            int addressType = in.readUnsignedByte();
            int address = addressType == 1 ? in.readInt() : 0;
            boolean local = addressType == 1 ? address == 0x7f000001
                : addressType == 2 && "127.0.0.1".equals(new String(readDomain(in), StandardCharsets.US_ASCII));
            if (allowedExitPort != 0 && local && port == allowedExitPort) {
                try (Socket exit = new Socket(InetAddress.getByName("127.0.0.1"), port)) {
                    exit.setSoTimeout(5000);
                    s.getOutputStream().write(new byte[] {0, 0});
                    // This fixture accepts only an inner VLESS IPv4 request and the UUID challenge.
                    byte[] request = new byte[26 + 37];
                    in.readFully(request);
                    exit.getOutputStream().write(request);
                    copy(exit.getInputStream(), s.getOutputStream());
                    relayed.incrementAndGet();
                }
                return;
            }
            if (port != 18061 || addressType != 1 || address != 0xc633643d)
                return;
            String expected = nonce;
            if (expected == null)
                return;
            byte[] challenge = (expected + "\n").getBytes(StandardCharsets.US_ASCII);
            byte[] actual = new byte[challenge.length];
            in.readFully(actual);
            if (!java.util.Arrays.equals(actual, challenge))
                return;
            OutputStream out = s.getOutputStream();
            out.write(new byte[] {0, 0});
            out.write(("TUN " + expected + "\n").getBytes(StandardCharsets.US_ASCII));
        } catch (IOException ignored) {
        }
    }
    private static byte[] readDomain(DataInputStream in) throws IOException {
        byte[] bytes = new byte[in.readUnsignedByte()];
        in.readFully(bytes);
        return bytes;
    }
    private static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[2048];
        for (int n; (n = in.read(buffer)) != -1;) out.write(buffer, 0, n);
    }
    public void close() throws IOException {
        server.close();
    }
}
