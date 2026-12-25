package in.minori.haruka.tetherbypass.core;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Plain sockets on whatever the OS routes by default. */
public final class DirectOutbound implements Outbound {

    @Override
    public InetAddress[] resolve(String host) throws IOException {
        return InetAddress.getAllByName(host);
    }

    @Override
    public Socket connect(InetAddress address, int port, int timeoutMs) throws IOException {
        Socket s = new Socket();
        try {
            s.setTcpNoDelay(true);
            s.connect(new InetSocketAddress(address, port), timeoutMs);
            return s;
        } catch (IOException | RuntimeException e) {
            try {
                s.close();
            } catch (IOException ignored) {
                // nothing to do
            }
            throw e;
        }
    }

    @Override
    public DatagramSocket openDatagram() throws IOException {
        return new DatagramSocket();
    }
}
