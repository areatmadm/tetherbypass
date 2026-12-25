package in.minori.haruka.tetherbypass.core;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * Runs the proxy core on a desktop JVM for testing:
 * {@code java -cp <classes> in.minori.haruka.tetherbypass.core.Main [port]}.
 *
 * Optional system properties: {@code tetherbypass.udpIdleMs} (UDP association idle timeout),
 * {@code tetherbypass.allowPublicClients=true} (accept clients from non-private addresses).
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : Socks5Server.DEFAULT_PORT;
        final SimpleDateFormat clock = new SimpleDateFormat("HH:mm:ss.SSS", Locale.ROOT);
        final Socks5Server server = new Socks5Server(port, new DirectOutbound(), line -> {
            synchronized (clock) {
                System.out.println(clock.format(new Date()) + " " + line);
            }
        });
        Long idle = Long.getLong("tetherbypass.udpIdleMs");
        if (idle != null) {
            server.setUdpIdleTimeoutMs(idle);
        }
        if (Boolean.getBoolean("tetherbypass.allowPublicClients")) {
            server.setPrivateClientsOnly(false);
        }
        server.start();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("stats: " + server.getStats());
            server.stop();
        }, "shutdown"));

        String lastStats = "";
        while (true) {
            Thread.sleep(10_000);
            String s = server.getStats().toString();
            if (!s.equals(lastStats)) {
                lastStats = s;
                System.out.println("stats: " + s);
            }
        }
    }
}
