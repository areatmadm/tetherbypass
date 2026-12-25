package in.minori.haruka.tetherbypass.core;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Socket;

/**
 * Everything the proxy does towards the internet goes through this interface, so a platform
 * layer can pin name resolution and every outbound socket to one specific network.
 */
public interface Outbound {

    /** Resolve a host name (or IP literal) on the outbound network. */
    InetAddress[] resolve(String host) throws IOException;

    /**
     * Create a TCP socket on the outbound network and connect it.
     * Must either return a connected socket or throw with nothing left open.
     */
    Socket connect(InetAddress address, int port, int timeoutMs) throws IOException;

    /** Create an unconnected UDP socket on the outbound network, bound to an ephemeral port. */
    DatagramSocket openDatagram() throws IOException;

    /** The outbound network is not usable right now (e.g. cellular not up yet). */
    final class UnavailableException extends IOException {
        private static final long serialVersionUID = 1L;

        public UnavailableException(String message) {
            super(message);
        }
    }
}
