package in.minori.haruka.tetherbypass.core;

import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;

/**
 * Minimal SOCKS5 server (RFC 1928): no authentication, CONNECT and UDP ASSOCIATE.
 *
 * Blocking I/O on a bounded cached thread pool: two threads per TCP session, three per UDP
 * association. An instance is single use: {@link #start()} once, {@link #stop()} once.
 */
public final class Socks5Server {

    /** Receives human-readable log lines. Called from arbitrary threads. */
    public interface Listener {
        void onLog(String line);
    }

    public static final int DEFAULT_PORT = 1080;

    private static final int CONNECT_TIMEOUT_MS = 10_000;
    private static final int HANDSHAKE_TIMEOUT_MS = 15_000;
    private static final int TCP_BUFFER = 64 * 1024;
    /** Largest UDP datagram we can receive. */
    private static final int UDP_MAX = 65535;
    /** Room in front of a received datagram for the largest IP-literal SOCKS5 UDP header. */
    private static final int UDP_HEADER_ROOM = 4 + 16 + 2;
    private static final long HALF_CLOSED_IDLE_MS = 5 * 60_000L;
    private static final long DEFAULT_UDP_IDLE_MS = 120_000L;
    private static final int UDP_SEND_FAILURE_LIMIT = 5;
    private static final long NAME_CACHE_MS = 60_000L;
    private static final long NAME_NEGATIVE_CACHE_MS = 10_000L;
    private static final int MAX_THREADS = 2048;
    private static final long THREAD_STACK_BYTES = 256 * 1024;

    private static final int CMD_CONNECT = 1;
    private static final int CMD_UDP_ASSOCIATE = 3;
    private static final int ATYP_IPV4 = 1;
    private static final int ATYP_DOMAIN = 3;
    private static final int ATYP_IPV6 = 4;

    private static final int REP_OK = 0;
    private static final int REP_GENERAL_FAILURE = 1;
    private static final int REP_NETWORK_UNREACHABLE = 3;
    private static final int REP_HOST_UNREACHABLE = 4;
    private static final int REP_CONNECTION_REFUSED = 5;
    private static final int REP_COMMAND_NOT_SUPPORTED = 7;
    private static final int REP_ATYP_NOT_SUPPORTED = 8;

    private final int port;
    private final Outbound outbound;
    private final Listener listener;
    private final Stats stats = new Stats();
    private final Set<Closeable> open = ConcurrentHashMap.newKeySet();
    private final AtomicInteger threadIds = new AtomicInteger();

    private volatile boolean running;
    private volatile boolean privateClientsOnly = true;
    private volatile long udpIdleMs = DEFAULT_UDP_IDLE_MS;
    private ServerSocket server;
    private ThreadPoolExecutor pool;
    private ScheduledThreadPoolExecutor timer;

    public Socks5Server(int port, Outbound outbound, Listener listener) {
        this.port = port;
        this.outbound = outbound;
        this.listener = listener;
    }

    public Stats getStats() {
        return stats;
    }

    public boolean isRunning() {
        return running;
    }

    /** The port actually bound (useful when constructed with port 0). */
    public synchronized int getPort() {
        return server != null ? server.getLocalPort() : port;
    }

    /**
     * When true (default), clients must come from a loopback, link-local or private (RFC 1918,
     * IPv6 ULA) address. The listener is on the wildcard address, so this keeps the proxy from
     * being usable from the carrier side of the phone.
     */
    public void setPrivateClientsOnly(boolean value) {
        privateClientsOnly = value;
    }

    /** UDP associations with no datagram in either direction for this long are closed. */
    public void setUdpIdleTimeoutMs(long value) {
        udpIdleMs = Math.max(1000L, value);
    }

    public synchronized void start() throws IOException {
        if (server != null) {
            throw new IllegalStateException("already started");
        }
        ServerSocket s = new ServerSocket();
        try {
            s.setReuseAddress(true);
            s.bind(new InetSocketAddress(port), 256);
        } catch (IOException | RuntimeException e) {
            closeQuietly(s);
            throw e;
        }
        server = s;
        ThreadFactory factory = r -> {
            Thread t = new Thread(null, r, "socks5-" + threadIds.incrementAndGet(), THREAD_STACK_BYTES);
            t.setDaemon(true);
            return t;
        };
        pool = new ThreadPoolExecutor(0, MAX_THREADS, 30L, TimeUnit.SECONDS, new SynchronousQueue<>(), factory);
        timer = new ScheduledThreadPoolExecutor(1, r -> {
            Thread t = new Thread(r, "socks5-timer");
            t.setDaemon(true);
            return t;
        });
        timer.setRemoveOnCancelPolicy(true);
        running = true;
        Thread acceptor = new Thread(() -> acceptLoop(s), "socks5-accept");
        acceptor.setDaemon(true);
        acceptor.start();
        log("listening on *:" + s.getLocalPort());
    }

    public synchronized void stop() {
        if (!running) {
            return;
        }
        running = false;
        closeQuietly(server);
        for (Closeable c : open) {
            closeQuietly(c);
        }
        open.clear();
        pool.shutdownNow();
        timer.shutdownNow();
        log("stopped");
    }

    // ------------------------------------------------------------------ accept / handshake

    private void acceptLoop(ServerSocket s) {
        while (running) {
            final Socket client;
            try {
                client = s.accept();
            } catch (IOException e) {
                if (!running || s.isClosed()) {
                    return;
                }
                // Typically "too many open files": back off instead of spinning.
                log("accept failed: " + e.getMessage());
                try {
                    Thread.sleep(200);
                } catch (InterruptedException ie) {
                    return;
                }
                continue;
            }
            if (privateClientsOnly && !isPrivate(client.getInetAddress())) {
                log("rejected non-private client " + client.getInetAddress().getHostAddress());
                closeQuietly(client);
                continue;
            }
            try {
                pool.execute(() -> handle(client));
            } catch (RejectedExecutionException e) {
                if (running) {
                    log("too many sessions, dropping " + client.getInetAddress().getHostAddress());
                }
                closeQuietly(client);
            }
        }
    }

    private void handle(Socket client) {
        try {
            track(client);
            client.setTcpNoDelay(true);
            client.setKeepAlive(true);
            client.setSoTimeout(HANDSHAKE_TIMEOUT_MS);
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();
            byte[] b = new byte[256];

            // Method negotiation. Nothing is read ahead: bytes after the request belong to the tunnel.
            int version = in.read();
            if (version != 5) {
                if (version >= 'A' && version <= 'Z') {
                    handleHttp(client, in, out, version);
                }
                return;
            }
            readFully(in, b, 1);
            int methods = b[0] & 0xff;
            readFully(in, b, methods);
            boolean noAuthOffered = false;
            for (int i = 0; i < methods; i++) {
                if (b[i] == 0) {
                    noAuthOffered = true;
                }
            }
            if (!noAuthOffered) {
                out.write(new byte[] {5, (byte) 0xff});
                out.flush();
                lingerClose(client, in);
                return;
            }
            out.write(new byte[] {5, 0});
            out.flush();

            // Request.
            readFully(in, b, 4);
            if (b[0] != 5) {
                return;
            }
            int cmd = b[1] & 0xff;
            int atyp = b[3] & 0xff;
            InetAddress address = null;
            String host = null;
            if (atyp == ATYP_IPV4 || atyp == ATYP_IPV6) {
                byte[] raw = new byte[atyp == ATYP_IPV4 ? 4 : 16];
                readFully(in, raw, raw.length);
                address = InetAddress.getByAddress(raw);
            } else if (atyp == ATYP_DOMAIN) {
                readFully(in, b, 1);
                int len = b[0] & 0xff;
                readFully(in, b, len);
                host = new String(b, 0, len, StandardCharsets.ISO_8859_1);
            } else {
                sendReply(out, REP_ATYP_NOT_SUPPORTED, null, 0);
                lingerClose(client, in);
                return;
            }
            readFully(in, b, 2);
            int dstPort = ((b[0] & 0xff) << 8) | (b[1] & 0xff);

            if (cmd == CMD_CONNECT) {
                handleConnect(client, in, out, host, address, dstPort);
            } else if (cmd == CMD_UDP_ASSOCIATE) {
                handleUdpAssociate(client, in, out);
            } else {
                sendReply(out, REP_COMMAND_NOT_SUPPORTED, null, 0);
            }
        } catch (IOException e) {
            // Client went away or stalled during the handshake; nothing worth reporting.
        } catch (RuntimeException e) {
            log("internal error: " + e);
        } finally {
            untrack(client);
        }
    }

    private void handleHttp(Socket client, InputStream input, OutputStream output, int first)
            throws IOException {
        HttpProxyRequest request;
        try {
            request = HttpProxyRequest.read(first, input);
        } catch (IOException failure) {
            String status = "501 Not Implemented".equals(failure.getMessage())
                    ? "501 Not Implemented" : "400 Bad Request";
            sendHttpStatus(output, status, false);
            lingerClose(client, input);
            return;
        }
        Socket remote;
        try {
            remote = connectOutbound(request.host, null, request.port);
        } catch (IOException failure) {
            sendHttpStatus(output, "502 Bad Gateway", false);
            lingerClose(client, input);
            return;
        }
        try {
            track(remote);
            remote.setTcpNoDelay(true);
            remote.setKeepAlive(true);
            stats.tcpTotal.incrementAndGet();
            stats.tcpActive.incrementAndGet();
            try {
                if (request.originRequest == null) {
                    sendHttpStatus(output, "200 Connection Established", true);
                    client.setSoTimeout(0);
                    new TcpSession(client, remote).run();
                } else {
                    remote.getOutputStream().write(request.originRequest);
                    stats.bytesUp.add(request.originRequest.length);
                    remote.setSoTimeout((int) HALF_CLOSED_IDLE_MS);
                    copyHttpResponse(remote, output);
                    lingerClose(client, input);
                }
            } finally {
                stats.tcpActive.decrementAndGet();
            }
        } finally {
            untrack(remote);
        }
    }

    private void copyHttpResponse(Socket remote, OutputStream output) throws IOException {
        InputStream input = remote.getInputStream();
        byte[] buffer = new byte[TCP_BUFFER];
        int count;
        while ((count = input.read(buffer)) != -1) {
            output.write(buffer, 0, count);
            stats.bytesDown.add(count);
        }
    }

    private static void sendHttpStatus(OutputStream output, String status, boolean tunnel) throws IOException {
        String response = "HTTP/1.1 " + status + "\r\n"
                + (tunnel ? "" : "Content-Length: 0\r\nConnection: close\r\n") + "\r\n";
        output.write(response.getBytes(StandardCharsets.US_ASCII));
        output.flush();
    }

    // ------------------------------------------------------------------ CONNECT

    private void handleConnect(Socket client, InputStream in, OutputStream out, String host,
            InetAddress address, int dstPort) throws IOException {
        String target = (host != null ? host : address.getHostAddress()) + ":" + dstPort;
        String from = client.getInetAddress().getHostAddress();
        Socket remote;
        try {
            remote = connectOutbound(host, address, dstPort);
        } catch (IOException e) {
            int rep = replyCodeFor(e);
            log("CONNECT " + target + " failed (rep=" + rep + "): " + describe(e));
            sendReply(out, rep, null, 0);
            return;
        }
        try {
            track(remote);
            remote.setTcpNoDelay(true);
            remote.setKeepAlive(true);
            sendReply(out, REP_OK, remote.getLocalAddress(), remote.getLocalPort());
            client.setSoTimeout(0);
            log("CONNECT " + target + " <- " + from);
            stats.tcpTotal.incrementAndGet();
            stats.tcpActive.incrementAndGet();
            try {
                new TcpSession(client, remote).run();
            } finally {
                stats.tcpActive.decrementAndGet();
            }
        } finally {
            untrack(remote);
        }
    }

    /** Resolve if needed, then try each address; the whole connect phase shares one 10 s budget. */
    private Socket connectOutbound(String host, InetAddress address, int dstPort) throws IOException {
        InetAddress[] candidates = address != null ? new InetAddress[] {address} : outbound.resolve(host);
        if (candidates == null || candidates.length == 0) {
            throw new UnknownHostException(host);
        }
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(CONNECT_TIMEOUT_MS);
        IOException last = null;
        for (int i = 0; i < candidates.length; i++) {
            long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (remaining <= 0) {
                break;
            }
            // Leave time for the remaining candidates, but give each attempt at least a second.
            long slice = Math.min(remaining, Math.max(1000L, remaining / (candidates.length - i)));
            try {
                return outbound.connect(candidates[i], dstPort, (int) slice);
            } catch (Outbound.UnavailableException e) {
                throw e;
            } catch (IOException e) {
                last = e;
            }
        }
        throw last != null ? last : new SocketTimeoutException("connect timed out");
    }

    /** Two pumps with half-close propagation; an error on either side tears the pair down. */
    private final class TcpSession {
        private final Socket client;
        private final Socket remote;
        private final AtomicInteger finishedDirections = new AtomicInteger();
        private final CountDownLatch downDone = new CountDownLatch(1);
        private volatile long lastActivity = System.nanoTime();
        private volatile ScheduledFuture<?> watchdog;

        TcpSession(Socket client, Socket remote) {
            this.client = client;
            this.remote = remote;
        }

        void run() {
            try {
                pool.execute(() -> {
                    try {
                        pump(remote, client, stats.bytesDown);
                    } finally {
                        downDone.countDown();
                    }
                });
            } catch (RejectedExecutionException e) {
                if (running) {
                    log("too many sessions, dropping tunnel");
                }
                return;
            }
            try {
                pump(client, remote, stats.bytesUp);
                awaitAfterAbortOnInterrupt(downDone, this::abort);
            } finally {
                ScheduledFuture<?> w = watchdog;
                if (w != null) {
                    w.cancel(false);
                }
            }
        }

        private void pump(Socket src, Socket dst, LongAdder counter) {
            byte[] buf = new byte[TCP_BUFFER];
            try {
                InputStream in = src.getInputStream();
                OutputStream out = dst.getOutputStream();
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    counter.add(n);
                    lastActivity = System.nanoTime();
                }
                if (finishedDirections.incrementAndGet() == 1) {
                    // First EOF: pass the FIN on and keep the other direction flowing, but do
                    // not let a half-closed tunnel sit silent forever.
                    dst.shutdownOutput();
                    lastActivity = System.nanoTime();
                    watchdog = timer.scheduleWithFixedDelay(() -> {
                        long idle = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - lastActivity);
                        if (idle > HALF_CLOSED_IDLE_MS) {
                            abort();
                        }
                    }, 30, 30, TimeUnit.SECONDS);
                }
            } catch (IOException | RuntimeException e) {
                abort();
            }
        }

        private void abort() {
            closeQuietly(client);
            closeQuietly(remote);
        }
    }

    // ------------------------------------------------------------------ UDP ASSOCIATE

    private void handleUdpAssociate(Socket control, InputStream in, OutputStream out) throws IOException {
        InetAddress local = control.getLocalAddress();
        DatagramSocket relay = null;
        DatagramSocket outSock = null;
        try {
            try {
                relay = bindRelay(local);
                track(relay);
                outSock = outbound.openDatagram();
                track(outSock);
                trySetBuffers(relay);
                trySetBuffers(outSock);
            } catch (IOException e) {
                int rep = e instanceof Outbound.UnavailableException ? REP_NETWORK_UNREACHABLE : REP_GENERAL_FAILURE;
                log("UDP ASSOCIATE failed (rep=" + rep + "): " + describe(e));
                sendReply(out, rep, null, 0);
                return;
            }
            sendReply(out, REP_OK, local, relay.getLocalPort());
            control.setSoTimeout(0);
            stats.udpTotal.incrementAndGet();
            stats.udpActive.incrementAndGet();
            try {
                new UdpAssociation(control, relay, outSock).run(in);
            } finally {
                stats.udpActive.decrementAndGet();
            }
        } finally {
            if (relay != null) {
                untrack(relay);
            }
            if (outSock != null) {
                untrack(outSock);
            }
        }
    }

    /** Client-facing socket: on the address the client already reached us on, ephemeral port. */
    private static DatagramSocket bindRelay(InetAddress local) throws IOException {
        try {
            return new DatagramSocket(new InetSocketAddress(local, 0));
        } catch (IOException e) {
            return new DatagramSocket(new InetSocketAddress(0));
        }
    }

    private static void trySetBuffers(DatagramSocket s) {
        try {
            s.setReceiveBufferSize(1 << 20);
            s.setSendBufferSize(1 << 20);
        } catch (IOException | RuntimeException ignored) {
            // The OS default is fine.
        }
    }

    private final class UdpAssociation {
        private final Socket control;
        private final InetAddress peer;
        private final DatagramSocket relay;
        private final DatagramSocket outSock;
        private final CountDownLatch workersDone = new CountDownLatch(2);
        private final HashMap<String, CachedName> names = new HashMap<>();
        private volatile InetSocketAddress clientAddr;
        private volatile long lastActivity = System.nanoTime();

        UdpAssociation(Socket control, DatagramSocket relay, DatagramSocket outSock) {
            this.control = control;
            this.peer = control.getInetAddress();
            this.relay = relay;
            this.outSock = outSock;
        }

        /** Runs on the control connection's thread; returns when the association is over. */
        void run(InputStream controlIn) {
            int started = 0;
            ScheduledFuture<?> idleCheck = null;
            try {
                pool.execute(() -> {
                    try {
                        clientToRemote();
                    } finally {
                        end();
                        workersDone.countDown();
                    }
                });
                started++;
                pool.execute(() -> {
                    try {
                        remoteToClient();
                    } finally {
                        end();
                        workersDone.countDown();
                    }
                });
                started++;
                long period = Math.max(250L, Math.min(10_000L, udpIdleMs / 4));
                idleCheck = timer.scheduleWithFixedDelay(() -> {
                    long idle = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - lastActivity);
                    if (idle > udpIdleMs) {
                        end();
                    }
                }, period, period, TimeUnit.MILLISECONDS);
                // The association lives exactly as long as the control connection. Anything
                // the client sends on it is ignored.
                byte[] sink = new byte[256];
                while (controlIn.read(sink) != -1) {
                    // discard
                }
            } catch (IOException e) {
                // control connection reset or closed by end()
            } catch (RejectedExecutionException e) {
                if (running) {
                    log("too many sessions, dropping UDP association");
                }
            } finally {
                if (idleCheck != null) {
                    idleCheck.cancel(false);
                }
                end();
                for (int i = started; i < 2; i++) {
                    workersDone.countDown();
                }
                awaitAfterAbortOnInterrupt(workersDone, this::end);
            }
        }

        private void end() {
            closeQuietly(control);
            relay.close();
            outSock.close();
        }

        private void clientToRemote() {
            byte[] buf = new byte[UDP_MAX];
            DatagramPacket in = new DatagramPacket(buf, buf.length);
            DatagramPacket out = new DatagramPacket(buf, 0);
            int sendFailures = 0;
            while (true) {
                in.setData(buf, 0, buf.length);
                try {
                    relay.receive(in);
                } catch (IOException e) {
                    return;
                }
                InetAddress srcIp = in.getAddress();
                if (srcIp == null || !srcIp.equals(peer)) {
                    continue; // not the host that owns the control connection
                }
                InetSocketAddress known = clientAddr;
                boolean first = known == null;
                if (first) {
                    clientAddr = new InetSocketAddress(srcIp, in.getPort());
                } else if (known.getPort() != in.getPort()) {
                    continue; // only the socket that sent the first datagram may use this relay
                }

                // +----+------+------+----------+----------+----------+
                // |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
                int len = in.getLength();
                if (len < 4 || buf[2] != 0) {
                    continue; // too short, or fragmented (not supported, RFC 1928 allows dropping)
                }
                int atyp = buf[3] & 0xff;
                int off;
                InetAddress dst;
                String label;
                try {
                    if (atyp == ATYP_IPV4 || atyp == ATYP_IPV6) {
                        int alen = atyp == ATYP_IPV4 ? 4 : 16;
                        off = 4 + alen;
                        if (len < off + 2) {
                            continue;
                        }
                        byte[] raw = new byte[alen];
                        System.arraycopy(buf, 4, raw, 0, alen);
                        dst = InetAddress.getByAddress(raw);
                        label = null;
                    } else if (atyp == ATYP_DOMAIN) {
                        if (len < 5) {
                            continue;
                        }
                        int hlen = buf[4] & 0xff;
                        off = 5 + hlen;
                        if (hlen == 0 || len < off + 2) {
                            continue;
                        }
                        label = new String(buf, 5, hlen, StandardCharsets.ISO_8859_1);
                        dst = resolveCached(label);
                        if (dst == null) {
                            continue;
                        }
                    } else {
                        continue;
                    }
                } catch (IOException e) {
                    continue;
                }
                int dstPort = ((buf[off] & 0xff) << 8) | (buf[off + 1] & 0xff);
                off += 2;
                if (dstPort == 0) {
                    continue;
                }
                if (first) {
                    log("UDP " + (label != null ? label : dst.getHostAddress()) + ":" + dstPort + " <- "
                            + srcIp.getHostAddress() + " (relay port " + relay.getLocalPort() + ")");
                }
                out.setData(buf, off, len - off);
                out.setAddress(dst);
                out.setPort(dstPort);
                try {
                    outSock.send(out);
                    sendFailures = 0;
                    stats.bytesUp.add(len - off);
                    lastActivity = System.nanoTime();
                } catch (IOException | RuntimeException e) {
                    if (outSock.isClosed()) {
                        return;
                    }
                    // A single failure is normal (e.g. no IPv6 route). A streak means the
                    // outbound network under this socket is gone: end the association so the
                    // client opens a fresh one on the current network.
                    if (++sendFailures >= UDP_SEND_FAILURE_LIMIT) {
                        log("UDP association closed after repeated send failures: " + describe(e));
                        return;
                    }
                }
            }
        }

        private void remoteToClient() {
            byte[] buf = new byte[UDP_HEADER_ROOM + UDP_MAX];
            DatagramPacket in = new DatagramPacket(buf, UDP_HEADER_ROOM, UDP_MAX);
            DatagramPacket out = new DatagramPacket(buf, 0);
            while (true) {
                in.setData(buf, UDP_HEADER_ROOM, UDP_MAX);
                try {
                    outSock.receive(in);
                } catch (IOException e) {
                    return;
                }
                InetSocketAddress client = clientAddr;
                InetAddress from = in.getAddress();
                if (client == null || from == null) {
                    continue;
                }
                // Write the header right in front of the payload: no copy of the datagram.
                byte[] raw = from.getAddress();
                int headerLen = 4 + raw.length + 2;
                int start = UDP_HEADER_ROOM - headerLen;
                buf[start] = 0;
                buf[start + 1] = 0;
                buf[start + 2] = 0;
                buf[start + 3] = (byte) (raw.length == 4 ? ATYP_IPV4 : ATYP_IPV6);
                System.arraycopy(raw, 0, buf, start + 4, raw.length);
                buf[UDP_HEADER_ROOM - 2] = (byte) (in.getPort() >> 8);
                buf[UDP_HEADER_ROOM - 1] = (byte) in.getPort();
                int n = in.getLength();
                out.setData(buf, start, headerLen + n);
                out.setSocketAddress(client);
                try {
                    relay.send(out);
                    stats.bytesDown.add(n);
                    lastActivity = System.nanoTime();
                } catch (IOException | RuntimeException e) {
                    if (relay.isClosed()) {
                        return;
                    }
                }
            }
        }

        /** Only called from the client-to-remote thread. Returns null when the name does not resolve. */
        private InetAddress resolveCached(String host) {
            long now = System.nanoTime();
            CachedName c = names.get(host);
            if (c != null && now - c.at < TimeUnit.MILLISECONDS.toNanos(c.address != null ? NAME_CACHE_MS : NAME_NEGATIVE_CACHE_MS)) {
                return c.address;
            }
            InetAddress resolved = null;
            try {
                InetAddress[] all = outbound.resolve(host);
                if (all != null && all.length > 0) {
                    resolved = all[0];
                }
            } catch (IOException | RuntimeException e) {
                // negative-cached below
            }
            if (names.size() > 256) {
                names.clear();
            }
            names.put(host, new CachedName(resolved, System.nanoTime()));
            return resolved;
        }
    }

    private static final class CachedName {
        final InetAddress address;
        final long at;

        CachedName(InetAddress address, long at) {
            this.address = address;
            this.at = at;
        }
    }

    // ------------------------------------------------------------------ helpers

    private void track(Closeable c) throws IOException {
        open.add(c);
        if (!running) {
            open.remove(c);
            closeQuietly(c);
            throw new IOException("server stopped");
        }
    }

    private void untrack(Closeable c) {
        open.remove(c);
        closeQuietly(c);
    }

    private void log(String line) {
        try {
            listener.onLog(line);
        } catch (RuntimeException ignored) {
            // A broken listener must not take a session down.
        }
    }

    private static void sendReply(OutputStream out, int rep, InetAddress bound, int boundPort) throws IOException {
        byte[] addr = bound != null ? bound.getAddress() : new byte[4];
        byte[] r = new byte[4 + addr.length + 2];
        r[0] = 5;
        r[1] = (byte) rep;
        r[2] = 0;
        r[3] = (byte) (addr.length == 4 ? ATYP_IPV4 : ATYP_IPV6);
        System.arraycopy(addr, 0, r, 4, addr.length);
        r[r.length - 2] = (byte) (boundPort >> 8);
        r[r.length - 1] = (byte) boundPort;
        out.write(r);
        out.flush();
    }

    private static int replyCodeFor(IOException e) {
        if (e instanceof Outbound.UnavailableException) {
            return REP_NETWORK_UNREACHABLE;
        }
        if (e instanceof UnknownHostException || e instanceof SocketTimeoutException
                || e instanceof NoRouteToHostException) {
            return REP_HOST_UNREACHABLE;
        }
        // Android reports errno names inside the message of a plain ConnectException.
        String m = String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT);
        if (m.contains("refused")) {
            return REP_CONNECTION_REFUSED;
        }
        if (m.contains("network is unreachable") || m.contains("enetunreach")) {
            return REP_NETWORK_UNREACHABLE;
        }
        if (m.contains("no route to host") || m.contains("ehostunreach") || m.contains("timed out")
                || m.contains("etimedout")) {
            return REP_HOST_UNREACHABLE;
        }
        if (e instanceof ConnectException) {
            return REP_CONNECTION_REFUSED;
        }
        return REP_GENERAL_FAILURE;
    }

    private static String describe(Throwable e) {
        String m = e.getMessage();
        return e.getClass().getSimpleName() + (m != null ? ": " + m : "");
    }

    private static boolean isPrivate(InetAddress a) {
        if (a == null) {
            return false;
        }
        if (a.isLoopbackAddress() || a.isSiteLocalAddress() || a.isLinkLocalAddress()) {
            return true;
        }
        byte[] raw = a.getAddress();
        return raw.length == 16 && (raw[0] & 0xfe) == 0xfc; // fc00::/7 unique local
    }

    private static void readFully(InputStream in, byte[] b, int len) throws IOException {
        int off = 0;
        while (off < len) {
            int n = in.read(b, off, len - off);
            if (n < 0) {
                throw new EOFException();
            }
            off += n;
        }
    }

    /** After an error reply with request bytes still unread: FIN first so the reply is not lost to a RST. */
    private static void lingerClose(Socket s, InputStream in) {
        try {
            s.shutdownOutput();
            s.setSoTimeout(1000);
            byte[] sink = new byte[512];
            int total = 0;
            int n;
            while (total < 4096 && (n = in.read(sink)) != -1) {
                total += n;
            }
        } catch (IOException ignored) {
            // closing anyway
        }
    }

    /** Wait for worker threads; if this thread is interrupted (server stop), abort the session and keep waiting. */
    private static void awaitAfterAbortOnInterrupt(CountDownLatch latch, Runnable abort) {
        boolean interrupted = false;
        while (true) {
            try {
                latch.await();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
                abort.run();
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private static void closeQuietly(Closeable c) {
        if (c == null) {
            return;
        }
        try {
            c.close();
        } catch (IOException | RuntimeException ignored) {
            // nothing to do
        }
    }
}
