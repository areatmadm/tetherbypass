package in.minori.haruka.tetherbypass;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

import in.minori.haruka.tetherbypass.core.Outbound;

/**
 * Pins DNS and every outbound socket to the cellular network.
 *
 * The network is requested explicitly, so it is brought up and kept up even while the phone's
 * default network is Wi-Fi. While no cellular network is available every operation fails with
 * {@link Outbound.UnavailableException}; nothing ever falls back to the default network.
 */
final class CellularOutbound implements Outbound {
    private final Context context;
    private final ConnectivityManager cm;
    private final LogBuffer log;
    private volatile Network network;
    private boolean requested;

    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override
        public void onAvailable(Network n) {
            network = n;
            String iface = interfaceName();
            log.add(context.getString(R.string.log_cell_available, iface != null ? iface : n.toString()));
        }

        @Override
        public void onLost(Network n) {
            if (n.equals(network)) {
                network = null;
                log.add(context.getString(R.string.log_cell_lost));
            }
        }
    };

    CellularOutbound(Context context, LogBuffer log) {
        this.context = context.getApplicationContext();
        this.cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        this.log = log;
    }

    synchronized void request() {
        if (requested) {
            return;
        }
        NetworkRequest request = new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build();
        try {
            cm.requestNetwork(request, callback);
            requested = true;
        } catch (RuntimeException e) {
            log.add(context.getString(R.string.log_cell_request_failed, String.valueOf(e)));
        }
    }

    synchronized void release() {
        if (!requested) {
            return;
        }
        requested = false;
        try {
            cm.unregisterNetworkCallback(callback);
        } catch (RuntimeException ignored) {
            // already unregistered
        }
        network = null;
    }

    boolean isAvailable() {
        return network != null;
    }

    /** Interface name of the bound cellular network (e.g. rmnet_data0), or null. */
    String interfaceName() {
        Network n = network;
        if (n == null) {
            return null;
        }
        try {
            LinkProperties lp = cm.getLinkProperties(n);
            return lp != null ? lp.getInterfaceName() : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private Network require() throws UnavailableException {
        Network n = network;
        if (n == null) {
            throw new UnavailableException("cellular network not available");
        }
        return n;
    }

    @Override
    public InetAddress[] resolve(String host) throws IOException {
        return require().getAllByName(host);
    }

    @Override
    public Socket connect(InetAddress address, int port, int timeoutMs) throws IOException {
        Network n = require();
        Socket s = new Socket();
        try {
            n.bindSocket(s);
            s.setTcpNoDelay(true);
            s.connect(new InetSocketAddress(address, port), timeoutMs);
            return s;
        } catch (IOException | RuntimeException e) {
            try {
                s.close();
            } catch (IOException ignored) {
                // nothing to do
            }
            if (e instanceof RuntimeException) {
                throw new IOException(e);
            }
            throw e;
        }
    }

    @Override
    public DatagramSocket openDatagram() throws IOException {
        Network n = require();
        DatagramSocket s = new DatagramSocket();
        try {
            n.bindSocket(s);
            return s;
        } catch (IOException | RuntimeException e) {
            s.close();
            if (e instanceof RuntimeException) {
                throw new IOException(e);
            }
            throw e;
        }
    }
}
