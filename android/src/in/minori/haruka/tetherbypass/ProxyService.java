package in.minori.haruka.tetherbypass;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;

import in.minori.haruka.tetherbypass.core.DirectOutbound;
import in.minori.haruka.tetherbypass.core.Outbound;
import in.minori.haruka.tetherbypass.core.Socks5Server;
import in.minori.haruka.tetherbypass.core.Stats;

/** Foreground service that owns the SOCKS5 server, the cellular network request and a wake lock. */
public final class ProxyService extends Service {
    static final String ACTION_START = "in.minori.haruka.tetherbypass.action.START";
    static final String ACTION_STOP = "in.minori.haruka.tetherbypass.action.STOP";

    static final String PREFS = "settings";
    static final String KEY_PORT = "port";
    static final String KEY_FORCE_CELLULAR = "force_cellular";
    /** True between an explicit start and an explicit stop; decides what a sticky restart does. */
    static final String KEY_WANT_RUNNING = "want_running";

    /** Shared with the activity; lives as long as the process. */
    static final LogBuffer LOG = new LogBuffer(300);

    private static final String CHANNEL_ID = "proxy";
    private static final int NOTIFICATION_ID = 1;
    private static final long NOTIFICATION_PERIOD_MS = 2000;

    private static volatile ProxyService instance;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable ticker = new Runnable() {
        @Override
        public void run() {
            updateNotification();
            main.postDelayed(this, NOTIFICATION_PERIOD_MS);
        }
    };

    private volatile Socks5Server server;
    private volatile CellularOutbound cellular;
    private PowerManager.WakeLock wakeLock;
    private boolean started;
    private int port;
    private String lastNotificationText;

    // ------------------------------------------------------------------ state for the activity

    static boolean isRunning() {
        return instance != null;
    }

    static int runningPort() {
        ProxyService s = instance;
        return s != null ? s.port : 0;
    }

    static Stats stats() {
        ProxyService s = instance;
        Socks5Server srv = s != null ? s.server : null;
        return srv != null ? srv.getStats() : null;
    }

    /** null: not forcing cellular; "": forcing but not connected yet; otherwise the interface name. */
    static String cellularInterface() {
        ProxyService s = instance;
        CellularOutbound c = s != null ? s.cellular : null;
        if (c == null) {
            return null;
        }
        if (!c.isAvailable()) {
            return "";
        }
        String name = c.interfaceName();
        return name != null ? name : "?";
    }

    // ------------------------------------------------------------------ lifecycle

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            prefs.edit().putBoolean(KEY_WANT_RUNNING, false).apply();
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (started) {
            return START_STICKY;
        }
        if (intent == null && !prefs.getBoolean(KEY_WANT_RUNNING, false)) {
            // Restarted by the system after the user had already stopped the proxy.
            stopSelf();
            return START_NOT_STICKY;
        }

        port = prefs.getInt(KEY_PORT, Socks5Server.DEFAULT_PORT);
        boolean forceCellular = prefs.getBoolean(KEY_FORCE_CELLULAR, true);

        createChannel();
        try {
            Notification n = buildNotification(statsText());
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIFICATION_ID, n);
            }
        } catch (RuntimeException e) {
            // e.g. ForegroundServiceStartNotAllowedException on a background restart.
            LOG.add(getString(R.string.log_fgs_failed, String.valueOf(e)));
            stopSelf();
            return START_NOT_STICKY;
        }
        started = true;
        prefs.edit().putBoolean(KEY_WANT_RUNNING, true).apply();
        LOG.add(getString(R.string.log_service_start, port, getString(forceCellular ? R.string.on : R.string.off)));

        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "tetherbypass:proxy");
        wakeLock.setReferenceCounted(false);
        wakeLock.acquire();

        Outbound outbound;
        if (forceCellular) {
            CellularOutbound c = new CellularOutbound(this, LOG);
            c.request();
            cellular = c;
            outbound = c;
        } else {
            outbound = new DirectOutbound();
        }

        final Socks5Server s = new Socks5Server(port, outbound, LOG::add);
        server = s;
        instance = this;
        // Binding the listener is quick, but keep all socket work off the main thread.
        new Thread(() -> {
            try {
                s.start();
            } catch (Exception e) {
                LOG.add(getString(R.string.log_start_failed, String.valueOf(e.getMessage())));
                main.post(() -> {
                    if (server == s) {
                        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(KEY_WANT_RUNNING, false).apply();
                        shutdown();
                        stopSelf();
                    }
                });
            }
        }, "proxy-start").start();

        main.postDelayed(ticker, NOTIFICATION_PERIOD_MS);
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        shutdown();
        super.onDestroy();
    }

    /** Idempotent. Releases everything acquired in onStartCommand. */
    private void shutdown() {
        main.removeCallbacks(ticker);
        if (instance == this) {
            instance = null;
        }
        final Socks5Server s = server;
        server = null;
        if (s != null) {
            new Thread(s::stop, "proxy-stop").start();
        }
        CellularOutbound c = cellular;
        cellular = null;
        if (c != null) {
            c.release();
        }
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        wakeLock = null;
        if (started) {
            started = false;
            LOG.add(getString(R.string.log_service_stop));
            stopForeground(STOP_FOREGROUND_REMOVE);
        }
    }

    // ------------------------------------------------------------------ notification

    private void createChannel() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        NotificationChannel channel = new NotificationChannel(CHANNEL_ID, getString(R.string.notif_channel),
                NotificationManager.IMPORTANCE_LOW);
        channel.setShowBadge(false);
        nm.createNotificationChannel(channel);
    }

    private String statsText() {
        Socks5Server s = server;
        if (s == null) {
            return getString(R.string.notif_text, 0, 0, Fmt.bytes(0), Fmt.bytes(0));
        }
        Stats st = s.getStats();
        return getString(R.string.notif_text, st.activeTcpSessions(), st.activeUdpAssociations(),
                Fmt.bytes(st.bytesUp()), Fmt.bytes(st.bytesDown()));
    }

    private Notification buildNotification(String text) {
        lastNotificationText = text;
        int flags = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), flags);
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, ProxyService.class).setAction(ACTION_STOP), flags);
        Notification.Builder b = new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle(getString(R.string.notif_title, port))
                .setContentText(text)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setContentIntent(open)
                .addAction(new Notification.Action.Builder(
                        Icon.createWithResource(this, R.drawable.ic_stat), getString(R.string.stop), stop).build());
        if (Build.VERSION.SDK_INT >= 31) {
            b.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }
        return b.build();
    }

    private void updateNotification() {
        if (!started) {
            return;
        }
        String text = statsText();
        if (text.equals(lastNotificationText)) {
            return;
        }
        getSystemService(NotificationManager.class).notify(NOTIFICATION_ID, buildNotification(text));
    }
}
