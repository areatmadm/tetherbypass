package in.minori.haruka.tetherbypass;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Lists the device's IPv4 interfaces and guesses which one is the tethering downstream. */
final class NetInfo {
    static final int KIND_TETHER = 0;
    static final int KIND_WIFI = 1;
    static final int KIND_CELLULAR = 2;
    static final int KIND_VPN = 3;
    static final int KIND_OTHER = 4;

    /** Hotspot / USB / Bluetooth tethering interface names seen on Samsung and AOSP devices. */
    private static final Pattern TETHER_NAMES =
            Pattern.compile("^(swlan|softap|ap|wlan[1-9]|rndis|usb|ncm|bt-pan|bnep|wigig)\\d*$");
    private static final Pattern CELLULAR_NAMES =
            Pattern.compile("^(rmnet|ccmni|v4-|pdp|clat|seth|wwan|epdg).*");

    static final class Entry {
        final String name;
        final String address;
        final int kind;

        Entry(String name, String address, int kind) {
            this.name = name;
            this.address = address;
            this.kind = kind;
        }
    }

    private NetInfo() {
    }

    static List<Entry> ipv4Interfaces(Context context) {
        Map<String, Integer> known = systemNetworks(context);
        List<Entry> out = new ArrayList<>();
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!ni.isUp() || ni.isLoopback()) {
                    continue;
                }
                for (InetAddress a : Collections.list(ni.getInetAddresses())) {
                    if (a instanceof Inet4Address) {
                        out.add(new Entry(ni.getName(), a.getHostAddress(), classify(ni.getName(), a, known)));
                    }
                }
            }
        } catch (Exception e) {
            // Enumeration can fail while interfaces come and go; show what we have.
        }
        Collections.sort(out, (x, y) -> x.kind != y.kind ? x.kind - y.kind : x.name.compareTo(y.name));
        return out;
    }

    /**
     * A tethering downstream is not a "Network" as far as ConnectivityManager is concerned, so
     * anything it reports is an upstream (Wi-Fi, cellular, VPN). What is left with a tethering
     * style name or a private address is where the PC connects.
     */
    private static int classify(String name, InetAddress address, Map<String, Integer> known) {
        Integer kind = known.get(name);
        if (kind != null) {
            return kind;
        }
        if (CELLULAR_NAMES.matcher(name).matches()) {
            return KIND_CELLULAR;
        }
        if (TETHER_NAMES.matcher(name).matches() || address.isSiteLocalAddress()) {
            return KIND_TETHER;
        }
        return KIND_OTHER;
    }

    @SuppressWarnings("deprecation") // getAllNetworks: still the simplest way to enumerate
    private static Map<String, Integer> systemNetworks(Context context) {
        Map<String, Integer> map = new HashMap<>();
        try {
            ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            for (Network n : cm.getAllNetworks()) {
                LinkProperties lp = cm.getLinkProperties(n);
                NetworkCapabilities nc = cm.getNetworkCapabilities(n);
                if (lp == null || lp.getInterfaceName() == null || nc == null) {
                    continue;
                }
                int kind = nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ? KIND_VPN
                        : nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? KIND_WIFI
                        : nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? KIND_CELLULAR
                        : KIND_OTHER;
                map.put(lp.getInterfaceName(), kind);
            }
        } catch (RuntimeException e) {
            // fall back to name patterns only
        }
        return map;
    }
}
