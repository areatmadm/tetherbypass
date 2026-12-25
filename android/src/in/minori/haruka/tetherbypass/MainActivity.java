package in.minori.haruka.tetherbypass;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.util.List;

import in.minori.haruka.tetherbypass.core.Socks5Server;
import in.minori.haruka.tetherbypass.core.Stats;

/** Single screen: start/stop, settings, where to point the PC, live counters and a short log. */
public final class MainActivity extends Activity {
    private static final int REQUEST_NOTIFICATIONS = 1;
    private static final int ACCENT = 0xFF00897B;
    private static final int LOG_LINES = 80;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };

    private SharedPreferences prefs;
    private TextView statusView;
    private Button toggleButton;
    private EditText portField;
    private Switch cellularSwitch;
    private TextView addressView;
    private TextView statsView;
    private TextView batteryView;
    private TextView logView;
    private long shownLogVersion = -1;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences(ProxyService.PREFS, MODE_PRIVATE);
        setContentView(buildUi());
    }

    @Override
    protected void onResume() {
        super.onResume();
        handler.post(tick);
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(tick);
        super.onPause();
    }

    // ------------------------------------------------------------------ UI construction

    private View buildUi() {
        int pad = dp(16);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(pad, pad, pad, pad);

        statusView = text(22, true);
        column.addView(statusView);

        toggleButton = new Button(this);
        toggleButton.setOnClickListener(v -> onToggle());
        column.addView(toggleButton, margins(matchWrap(), 0, 8, 0, 8));

        // Port
        LinearLayout portRow = new LinearLayout(this);
        portRow.setOrientation(LinearLayout.HORIZONTAL);
        portRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView portLabel = text(16, false);
        portLabel.setText(R.string.port_label);
        portRow.addView(portLabel, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        portField = new EditText(this);
        portField.setInputType(InputType.TYPE_CLASS_NUMBER);
        portField.setFilters(new InputFilter[] {new InputFilter.LengthFilter(5)});
        portField.setEms(5);
        portField.setGravity(Gravity.END);
        portField.setText(String.valueOf(prefs.getInt(ProxyService.KEY_PORT, Socks5Server.DEFAULT_PORT)));
        // Persist as soon as the field holds a usable port, not only when Start is pressed.
        portField.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence text, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence text, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable text) {
                int port = parsePort(text.toString());
                if (port > 0) {
                    prefs.edit().putInt(ProxyService.KEY_PORT, port).apply();
                }
            }
        });
        portRow.addView(portField);
        column.addView(portRow);

        // Force cellular
        cellularSwitch = new Switch(this);
        cellularSwitch.setText(R.string.force_cellular);
        cellularSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        cellularSwitch.setChecked(prefs.getBoolean(ProxyService.KEY_FORCE_CELLULAR, true));
        cellularSwitch.setOnCheckedChangeListener((button, checked) ->
                prefs.edit().putBoolean(ProxyService.KEY_FORCE_CELLULAR, checked).apply());
        column.addView(cellularSwitch, margins(matchWrap(), 0, 4, 0, 0));
        TextView cellularHint = text(13, false);
        cellularHint.setText(R.string.force_cellular_hint);
        cellularHint.setAlpha(0.7f);
        column.addView(cellularHint);

        column.addView(header(R.string.section_addresses));
        addressView = text(15, false);
        addressView.setTextIsSelectable(true);
        column.addView(addressView);

        column.addView(header(R.string.section_stats));
        statsView = text(15, false);
        column.addView(statsView);

        batteryView = text(13, false);
        batteryView.setAlpha(0.7f);
        column.addView(batteryView, margins(matchWrap(), 0, 12, 0, 0));
        Button batteryButton = new Button(this);
        batteryButton.setText(R.string.battery_button);
        batteryButton.setOnClickListener(v -> openBatterySettings());
        column.addView(batteryButton, margins(matchWrap(), 0, 4, 0, 0));

        column.addView(header(R.string.section_log));
        logView = text(11, false);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextIsSelectable(true);
        column.addView(logView);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(column, new ScrollView.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        // Android 15+ draws edge to edge for apps targeting 35+: keep content clear of the bars.
        scroll.setOnApplyWindowInsetsListener((v, insets) -> {
            applyInsets(v, insets);
            return insets;
        });
        return scroll;
    }

    @SuppressWarnings("deprecation") // getSystemWindowInset*: the only API before 30
    private static void applyInsets(View v, WindowInsets insets) {
        if (Build.VERSION.SDK_INT >= 30) {
            Insets i = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()
                    | WindowInsets.Type.ime());
            v.setPadding(i.left, i.top, i.right, i.bottom);
        } else {
            v.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
        }
    }

    private TextView text(int sp, boolean bold) {
        TextView t = new TextView(this);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        if (bold) {
            t.setTypeface(Typeface.DEFAULT_BOLD);
        }
        t.setLineSpacing(dp(2), 1f);
        return t;
    }

    private TextView header(int resId) {
        TextView t = text(13, true);
        t.setText(resId);
        t.setTextColor(ACCENT);
        t.setLayoutParams(margins(matchWrap(), 0, 20, 0, 4));
        return t;
    }

    private static LinearLayout.LayoutParams matchWrap() {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private LinearLayout.LayoutParams margins(LinearLayout.LayoutParams lp, int l, int t, int r, int b) {
        lp.setMargins(dp(l), dp(t), dp(r), dp(b));
        return lp;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    // ------------------------------------------------------------------ actions

    private void onToggle() {
        if (ProxyService.isRunning()) {
            prefs.edit().putBoolean(ProxyService.KEY_WANT_RUNNING, false).apply();
            stopService(new Intent(this, ProxyService.class));
            handler.postDelayed(this::refresh, 200);
            return;
        }
        int port = parsePort(portField.getText().toString());
        if (port < 0) {
            Toast.makeText(this, R.string.port_invalid, Toast.LENGTH_LONG).show();
            return;
        }
        prefs.edit()
                .putInt(ProxyService.KEY_PORT, port)
                .putBoolean(ProxyService.KEY_FORCE_CELLULAR, cellularSwitch.isChecked())
                .apply();
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            // The service starts either way once the dialog is answered; without the permission
            // the ongoing notification is simply not shown in the shade.
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, REQUEST_NOTIFICATIONS);
            return;
        }
        startProxy();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQUEST_NOTIFICATIONS) {
            startProxy();
        }
    }

    private void startProxy() {
        startForegroundService(new Intent(this, ProxyService.class).setAction(ProxyService.ACTION_START));
        handler.postDelayed(this::refresh, 200);
    }

    private void openBatterySettings() {
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        Intent intent = pm.isIgnoringBatteryOptimizations(getPackageName())
                ? new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                : new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:" + getPackageName()));
        try {
            startActivity(intent);
        } catch (RuntimeException e) {
            Toast.makeText(this, R.string.battery_unavailable, Toast.LENGTH_LONG).show();
        }
    }

    // ------------------------------------------------------------------ periodic refresh

    private void refresh() {
        boolean running = ProxyService.isRunning();
        int port = running ? ProxyService.runningPort() : shownPort();
        statusView.setText(running ? getString(R.string.status_running, port) : getString(R.string.status_stopped));
        statusView.setTextColor(running ? ACCENT : 0xFF9E9E9E);
        toggleButton.setText(running ? R.string.stop : R.string.start);
        portField.setEnabled(!running);
        cellularSwitch.setEnabled(!running);

        addressView.setText(addressText(port));
        statsView.setText(statsText(running));

        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        batteryView.setText(pm.isIgnoringBatteryOptimizations(getPackageName())
                ? R.string.battery_exempt : R.string.battery_not_exempt);

        long version = ProxyService.LOG.version();
        if (version != shownLogVersion) {
            shownLogVersion = version;
            logView.setText(ProxyService.LOG.newestFirst(LOG_LINES));
        }
    }

    private int shownPort() {
        int port = parsePort(portField.getText().toString());
        return port > 0 ? port : prefs.getInt(ProxyService.KEY_PORT, Socks5Server.DEFAULT_PORT);
    }

    /** A port an unprivileged app can listen on, or -1. */
    private static int parsePort(String text) {
        try {
            int port = Integer.parseInt(text.trim());
            return port >= 1024 && port <= 65535 ? port : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private CharSequence addressText(int port) {
        List<NetInfo.Entry> entries = NetInfo.ipv4Interfaces(this);
        SpannableStringBuilder sb = new SpannableStringBuilder();
        boolean tether = false;
        for (NetInfo.Entry e : entries) {
            if (sb.length() > 0) {
                sb.append('\n');
            }
            int start = sb.length();
            sb.append(e.name).append("   ").append(e.address);
            if (e.kind == NetInfo.KIND_TETHER) {
                tether = true;
                sb.append("   ").append(getString(R.string.addr_connect_here, port));
                sb.setSpan(new StyleSpan(Typeface.BOLD), start, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                sb.setSpan(new ForegroundColorSpan(ACCENT), start, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            } else {
                int label = e.kind == NetInfo.KIND_WIFI ? R.string.kind_wifi
                        : e.kind == NetInfo.KIND_CELLULAR ? R.string.kind_cellular
                        : e.kind == NetInfo.KIND_VPN ? R.string.kind_vpn : R.string.kind_other;
                sb.append("   (").append(getString(label)).append(')');
            }
        }
        if (entries.isEmpty()) {
            sb.append(getString(R.string.addr_none));
        }
        if (!tether) {
            sb.append('\n').append(getString(R.string.addr_no_tether));
        }
        return sb;
    }

    private String statsText(boolean running) {
        Stats st = ProxyService.stats();
        String counters = st == null
                ? getString(R.string.stats_format, 0, 0L, 0, 0L, Fmt.bytes(0), Fmt.bytes(0))
                : getString(R.string.stats_format, st.activeTcpSessions(), st.totalTcpSessions(),
                        st.activeUdpAssociations(), st.totalUdpAssociations(),
                        Fmt.bytes(st.bytesUp()), Fmt.bytes(st.bytesDown()));
        if (!running) {
            return counters;
        }
        String iface = ProxyService.cellularInterface();
        String cellular = iface == null ? getString(R.string.cellular_off)
                : iface.isEmpty() ? getString(R.string.cellular_waiting)
                : getString(R.string.cellular_connected, iface);
        return counters + "\n" + getString(R.string.cellular_line, cellular);
    }
}
