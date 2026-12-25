package in.minori.haruka.tetherbypass;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.content.res.ColorStateList;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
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

/** Shows the sharing control and connection address, with optional settings and diagnostics. */
public final class MainActivity extends Activity {
    private static final int REQUEST_NOTIFICATIONS = 1;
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
    private TextView statusHint;
    private TextView connectionView;
    private Button copyAddressButton;
    private String connectionAddress;
    private int accentColor;
    private boolean darkTheme;
    private Boolean pendingRunning;
    private long pendingUntil;
    private Button settingsButton;
    private LinearLayout settingsContent;
    private TextView settingsHint;
    private LinearLayout detailsContent;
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
        darkTheme = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
        accentColor = darkTheme ? 0xFF80CBC4 : 0xFF00796B;
        setContentView(buildUi());
        refresh();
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
        LinearLayout column = vertical();
        column.setPadding(dp(16), dp(20), dp(16), dp(24));
        column.setFocusableInTouchMode(true);
        column.setDescendantFocusability(ViewGroup.FOCUS_BEFORE_DESCENDANTS);

        TextView title = text(26, true);
        title.setText(R.string.app_name);
        column.addView(title);

        LinearLayout controls = card();
        TextView shareTitle = text(16, true);
        shareTitle.setText(R.string.home_title);
        controls.addView(shareTitle, margins(matchWrap(), 0, 0, 0, 4));
        statusView = text(22, true);
        controls.addView(statusView);
        statusHint = text(14, false);
        controls.addView(statusHint, margins(matchWrap(), 0, 4, 0, 10));
        toggleButton = new Button(this);
        toggleButton.setMinimumHeight(dp(48));
        toggleButton.setOnClickListener(v -> onToggle());
        controls.addView(toggleButton, matchWrap());
        column.addView(controls, margins(matchWrap(), 0, 16, 0, 0));

        LinearLayout connection = card();
        TextView connectionTitle = text(18, true);
        connectionTitle.setText(R.string.connect_title);
        connection.addView(connectionTitle);
        TextView steps = text(14, false);
        steps.setText(R.string.connect_instructions);
        connection.addView(steps, margins(matchWrap(), 0, 6, 0, 12));
        TextView addressLabel = text(13, true);
        addressLabel.setText(R.string.connect_address_label);
        connection.addView(addressLabel);
        connectionView = text(18, true);
        connectionView.setTextIsSelectable(true);
        connection.addView(connectionView, margins(matchWrap(), 0, 2, 0, 0));
        copyAddressButton = new Button(this);
        copyAddressButton.setText(R.string.connect_copy);
        copyAddressButton.setOnClickListener(v -> copyConnectionAddress());
        connection.addView(copyAddressButton, margins(matchWrap(), 0, 4, 0, 4));
        TextView desktopHelp = text(13, false);
        desktopHelp.setText(R.string.connect_desktop_help);
        connection.addView(desktopHelp, margins(matchWrap(), 0, 6, 0, 2));

        LinearLayout mobileHelp = vertical();
        TextView iosHelp = text(14, false);
        iosHelp.setText(R.string.connect_mobile_ios);
        mobileHelp.addView(iosHelp, margins(matchWrap(), 0, 4, 0, 8));
        TextView androidHelp = text(14, false);
        androidHelp.setText(R.string.connect_mobile_android);
        mobileHelp.addView(androidHelp, margins(matchWrap(), 0, 0, 0, 8));
        TextView proxyHint = text(13, false);
        proxyHint.setText(R.string.connect_mobile_hint);
        mobileHelp.addView(proxyHint, margins(matchWrap(), 0, 0, 0, 4));
        connection.addView(disclosureButton(R.string.connect_mobile_help, mobileHelp), matchWrap());
        connection.addView(mobileHelp);
        column.addView(connection, margins(matchWrap(), 0, 12, 0, 0));

        settingsContent = buildSettings();
        settingsButton = disclosureButton(R.string.advanced_settings, settingsContent);
        column.addView(settingsButton, margins(matchWrap(), 0, 12, 0, 0));
        column.addView(settingsContent);

        detailsContent = buildDetails();
        column.addView(disclosureButton(R.string.connection_details, detailsContent), matchWrap());
        column.addView(detailsContent);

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

    private LinearLayout buildSettings() {
        LinearLayout settings = card();
        LinearLayout portRow = new LinearLayout(this);
        portRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView portLabel = text(16, false);
        portLabel.setText(R.string.port_label);
        portRow.addView(portLabel, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        portField = new EditText(this);
        portField.setInputType(InputType.TYPE_CLASS_NUMBER);
        portField.setFilters(new InputFilter[] {new InputFilter.LengthFilter(5)});
        portField.setEms(5);
        portField.setGravity(Gravity.END);
        portField.setText(String.valueOf(savedPort()));
        portField.setId(View.generateViewId());
        portLabel.setLabelFor(portField.getId());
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
        settings.addView(portRow);

        cellularSwitch = new Switch(this);
        cellularSwitch.setText(R.string.force_cellular);
        cellularSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        cellularSwitch.setChecked(savedCellular());
        cellularSwitch.setOnCheckedChangeListener((button, checked) ->
                prefs.edit().putBoolean(ProxyService.KEY_FORCE_CELLULAR, checked).apply());
        settings.addView(cellularSwitch, margins(matchWrap(), 0, 4, 0, 0));
        TextView cellularHint = text(13, false);
        cellularHint.setText(R.string.force_cellular_hint);
        settings.addView(cellularHint);
        settingsHint = text(13, false);
        settingsHint.setText(R.string.advanced_restart_hint);
        settings.addView(settingsHint, margins(matchWrap(), 0, 8, 0, 0));

        batteryView = text(13, false);
        settings.addView(batteryView, margins(matchWrap(), 0, 16, 0, 0));
        Button batteryButton = new Button(this);
        batteryButton.setText(R.string.battery_button);
        batteryButton.setOnClickListener(v -> openBatterySettings());
        settings.addView(batteryButton, margins(matchWrap(), 0, 4, 0, 0));
        return settings;
    }

    private LinearLayout buildDetails() {
        LinearLayout details = card();
        details.addView(header(R.string.section_stats));
        statsView = text(15, false);
        details.addView(statsView);
        details.addView(header(R.string.section_addresses));
        addressView = text(15, false);
        addressView.setTextIsSelectable(true);
        details.addView(addressView);
        details.addView(header(R.string.section_log));
        logView = text(12, false);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextIsSelectable(true);
        details.addView(logView);
        return details;
    }

    private LinearLayout vertical() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private LinearLayout card() {
        LinearLayout layout = vertical();
        int padding = dp(16);
        layout.setPadding(padding, padding, padding, padding);
        GradientDrawable background = new GradientDrawable();
        background.setCornerRadius(dp(14));
        background.setColor(darkTheme ? 0x14FFFFFF : 0x08000000);
        layout.setBackground(background);
        return layout;
    }

    private Button disclosureButton(int title, View content) {
        Button button = new Button(this, null, android.R.attr.borderlessButtonStyle);
        button.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        button.setAllCaps(false);
        button.setMinimumHeight(dp(48));
        button.setOnClickListener(v -> {
            setDisclosure(button, title, content, content.getVisibility() != View.VISIBLE);
            refresh();
        });
        setDisclosure(button, title, content, false);
        return button;
    }

    private void setDisclosure(Button button, int title, View content, boolean expanded) {
        content.setVisibility(expanded ? View.VISIBLE : View.GONE);
        String label = getString(title);
        button.setText(getString(expanded ? R.string.disclosure_open : R.string.disclosure_closed, label));
        button.setContentDescription(getString(expanded ? R.string.disclosure_hide : R.string.disclosure_show, label));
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
        t.setTextColor(accentColor);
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
        if (pendingRunning != null) {
            return;
        }
        if (ProxyService.isRunning()) {
            prefs.edit().putBoolean(ProxyService.KEY_WANT_RUNNING, false).apply();
            beginTransition(false);
            stopService(new Intent(this, ProxyService.class));
            handler.postDelayed(this::refresh, 200);
            return;
        }
        int port = parsePort(portField.getText().toString());
        if (port < 0) {
            setDisclosure(settingsButton, R.string.advanced_settings, settingsContent, true);
            portField.requestFocus();
            portField.setError(getString(R.string.port_invalid));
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
        beginTransition(true);
        try {
            startForegroundService(new Intent(this, ProxyService.class).setAction(ProxyService.ACTION_START));
        } catch (RuntimeException error) {
            pendingRunning = null;
            refresh();
            Toast.makeText(this, R.string.home_start_failed, Toast.LENGTH_LONG).show();
            return;
        }
        handler.postDelayed(this::refresh, 200);
    }

    private void beginTransition(boolean running) {
        pendingRunning = running;
        pendingUntil = SystemClock.elapsedRealtime() + 4000;
        refresh();
    }

    private void copyConnectionAddress() {
        if (connectionAddress == null) {
            return;
        }
        ClipboardManager clipboard = getSystemService(ClipboardManager.class);
        clipboard.setPrimaryClip(ClipData.newPlainText(getString(R.string.connect_address_label), connectionAddress));
        if (Build.VERSION.SDK_INT < 33) {
            Toast.makeText(this, R.string.connect_copied, Toast.LENGTH_SHORT).show();
        }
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
        if (pendingRunning != null && (pendingRunning == running || SystemClock.elapsedRealtime() >= pendingUntil)) {
            if (pendingRunning && !running) {
                Toast.makeText(this, R.string.home_start_failed, Toast.LENGTH_LONG).show();
            }
            pendingRunning = null;
        }

        boolean cellularWaiting = running && "".equals(ProxyService.cellularInterface());
        int port = running ? ProxyService.runningPort() : shownPort();
        statusView.setText(pendingRunning != null ? (pendingRunning ? R.string.home_starting : R.string.home_stopping)
                : running ? (cellularWaiting ? R.string.home_waiting_cellular : R.string.home_running)
                : R.string.home_stopped);
        statusView.setTextColor(running && !cellularWaiting ? accentColor : defaultTextColor());
        statusHint.setText(cellularWaiting ? R.string.home_cellular_hint
                : running ? R.string.home_running_hint : R.string.home_ready_hint);
        toggleButton.setText(running ? R.string.home_stop : R.string.home_start);
        toggleButton.setEnabled(pendingRunning == null);
        toggleButton.setBackgroundTintList(running ? null : ColorStateList.valueOf(accentColor));
        toggleButton.setTextColor(running ? defaultTextColor() : (darkTheme ? 0xFF102621 : 0xFFFFFFFF));
        portField.setEnabled(!running && pendingRunning == null);
        cellularSwitch.setEnabled(!running && pendingRunning == null);
        settingsHint.setVisibility(running ? View.VISIBLE : View.GONE);

        List<NetInfo.Entry> entries = NetInfo.ipv4Interfaces(this);
        connectionAddress = null;
        for (NetInfo.Entry entry : entries) {
            if (entry.kind == NetInfo.KIND_TETHER) {
                connectionAddress = entry.address + ":" + port;
                break;
            }
        }
        CharSequence address = connectionAddress == null
                ? getText(R.string.connect_pending) : connectionAddress;
        if (!TextUtils.equals(connectionView.getText(), address)) {
            connectionView.setText(address);
        }
        copyAddressButton.setVisibility(connectionAddress == null ? View.GONE : View.VISIBLE);
        if (detailsContent.getVisibility() == View.VISIBLE) {
            replaceIfChanged(addressView, addressText(entries, port));
            replaceIfChanged(statsView, statsText(running));
            long version = ProxyService.LOG.version();
            if (version != shownLogVersion) {
                shownLogVersion = version;
                logView.setText(ProxyService.LOG.newestFirst(LOG_LINES));
            }
        }
        if (settingsContent.getVisibility() == View.VISIBLE) {
            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            batteryView.setText(pm.isIgnoringBatteryOptimizations(getPackageName())
                    ? R.string.battery_exempt : R.string.battery_not_exempt);
        }
    }

    private int defaultTextColor() {
        return statusHint.getCurrentTextColor();
    }

    private static void replaceIfChanged(TextView view, CharSequence next) {
        if (!TextUtils.equals(view.getText(), next)) {
            view.setText(next);
        }
    }

    private int shownPort() {
        int port = parsePort(portField.getText().toString());
        return port > 0 ? port : savedPort();
    }

    private int savedPort() {
        try {
            int port = prefs.getInt(ProxyService.KEY_PORT, Socks5Server.DEFAULT_PORT);
            return port >= 1024 && port <= 65535 ? port : Socks5Server.DEFAULT_PORT;
        } catch (ClassCastException ignored) {
            return Socks5Server.DEFAULT_PORT;
        }
    }

    private boolean savedCellular() {
        try {
            return prefs.getBoolean(ProxyService.KEY_FORCE_CELLULAR, true);
        } catch (ClassCastException ignored) {
            return true;
        }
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

    private CharSequence addressText(List<NetInfo.Entry> entries, int port) {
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
                sb.setSpan(new ForegroundColorSpan(accentColor), start, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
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
