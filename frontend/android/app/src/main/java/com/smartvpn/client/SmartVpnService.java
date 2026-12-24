package com.smartvpn.client;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.util.concurrent.CompletableFuture;

/**
 * The tunnel, and the foreground service that keeps it.
 *
 * <p>This is the half of the Android design the platform insists on: only a
 * VpnService can create the interface, and only the app's own process can hold
 * its file descriptor. The kernel is linked into that same process and is given
 * the descriptor, which is why the service and the kernel are one process and
 * why the tunnel is reported to the Go side the moment it exists rather than
 * being discovered.
 *
 * <p>The routes, the resolver and the interface name are the system's: this
 * class asks for them and then reads back what it was given, because that is
 * what the checks page has to report.
 */
public class SmartVpnService extends VpnService {

    public static final String ACTION_START = "com.smartvpn.client.START";
    public static final String ACTION_STOP = "com.smartvpn.client.STOP";

    private static final String CHANNEL_ID = "smartvpn";
    private static final int NOTIFICATION_ID = 1;

    /** The address of this side of the tunnel. It is carried by nothing else. */
    private static final String TUN_ADDRESS = "172.16.0.1";
    private static final int TUN_PREFIX = 30;

    /**
     * The resolver applications are given. It is inside the fake-ip range the
     * kernel hands out (198.18.0.0/16 in the generated configuration), so a
     * lookup arrives at the tunnel, is hijacked there and answered by the
     * kernel's own resolver — which is what makes the answers impossible to
     * obtain behind the tunnel's back.
     */
    private static final String TUN_DNS = "198.18.0.2";

    /**
     * Where one establishment's answer goes. The window asks for the tunnel
     * over the method channel and has to be answered when the system has
     * finished granting it, which is one callback later.
     */
    public interface Listener {
        void onTunnel(boolean established, String message);
    }

    private static Listener pending;
    // Service lifecycle and method-channel requests both run on the main thread.
    private static SmartVpnService running;
    private CompletableFuture<Void> pendingStop;
    volatile boolean systemStarted;

    static void setListener(Listener listener) {
        pending = listener;
    }

    private ParcelFileDescriptor tunnel;
    /** Descriptor reported to the native backend for this VPN session. */
    private int tunnelFd;
    private ConnectivityManager.NetworkCallback vpnCallback;
    private ConnectivityManager.NetworkCallback adaptiveNetworkCallback;
    private final android.os.Handler networkHandler = new android.os.Handler(android.os.Looper.getMainLooper());
    private volatile long uplinkGeneration;
    private volatile String physicalTransport = "unknown";
    private final Runnable uplinkChanged = () -> {
        if (tunnel == null || adaptiveNetworkCallback == null) return;
        uplinkGeneration++;
        android.util.Log.i("SmartVPN", "physical uplink changed: " + physicalTransport
                + ", generation " + uplinkGeneration);
        reportTunnel();
    };

    @Override
    public void onCreate() {
        super.onCreate();
        CoreBridge.attachService(this);
        running = this;
        createChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            IOException failure = closeTunnel();
            stopSelfResult(startId);
            answerStop(failure);
            return START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) systemStarted = true;
        if (tunnel != null) {
            answer(true, "");
            return START_NOT_STICKY;
        }
        startForeground(NOTIFICATION_ID, notification("正在建立隧道"));
        boolean systemStart = !ACTION_START.equals(action);
        String bootstrap = null;
        if (systemStart) {
            try {
                bootstrap = CoreBridge.startConfigured(getApplicationContext());
                if (bootstrap == null || new JSONObject(bootstrap).optInt("port") <= 0) {
                    throw new IllegalStateException("local service unavailable");
                }
            } catch (Exception error) {
                android.util.Log.w("SmartVPN", "always-on bootstrap failed");
                stopSelf();
                return START_NOT_STICKY;
            }
        }
        String failure = establish();
        answer(failure == null, failure == null ? "" : failure);
        if (failure != null) {
            stopSelf();
        } else if (systemStart) {
            resumeLastConnection(bootstrap, startId);
        }
        return START_NOT_STICKY;
    }

    private void resumeLastConnection(String bootstrap, int startId) {
        updateNotification("正在恢复上次连接");
        new Thread(() -> {
            java.net.HttpURLConnection http = null;
            try {
                JSONObject record = new JSONObject(bootstrap);
                java.net.URL url = new java.net.URL("http", "127.0.0.1", record.getInt("port"),
                        "/api/connect?resume=last");
                http = (java.net.HttpURLConnection) url.openConnection(java.net.Proxy.NO_PROXY);
                http.setInstanceFollowRedirects(false);
                http.setConnectTimeout(5000);
                http.setReadTimeout(90000);
                http.setRequestMethod("POST");
                http.setRequestProperty("Authorization", "Bearer " + record.getString("token"));
                if (http.getResponseCode() != 200) throw new java.io.IOException("connect failed");
                if (!BuildConfig.SMARTVPN_RUST_CORE_ENABLED) {
                    new android.os.Handler(getMainLooper()).post(() -> {
                        if (tunnel != null) updateNotification("已连接");
                    });
                }
            } catch (Exception error) {
                android.util.Log.w("SmartVPN", "always-on connection failed");
                new android.os.Handler(getMainLooper()).post(() -> stopSelfResult(startId));
            } finally {
                if (http != null) http.disconnect();
            }
        }, "smartvpn-resume").start();
    }

    /**
     * Asks the system for the tunnel and hands the descriptor to the kernel.
     *
     * <p>Returns null on success, or a reason in the user's language. Failure is
     * answered rather than thrown: the window is waiting, and a dialog that
     * never gets an answer is worse than one that says what went wrong.
     */
    private String establish() {
        Builder builder = new Builder();
        builder.setSession(getApplicationInfo().loadLabel(getPackageManager()).toString());
        builder.setMtu(1500);
        try {
            builder.addAddress(TUN_ADDRESS, TUN_PREFIX);
            builder.addDnsServer(TUN_DNS);
            builder.addRoute("0.0.0.0", 0);
            // IPv6 is routed into the tunnel as well, without an address of its
            // own: the resolver hands out no AAAA records on purpose, so nothing
            // resolves to an address the tunnel cannot carry, and leaving the
            // family unrouted would let an address that is already known leave
            // the device unproxied.
            builder.addRoute("::", 0);
        } catch (Exception error) {
            return "无法建立隧道：" + error.getMessage();
        }
        try {
            // This app's own traffic stays outside the tunnel, and that is
            // deliberate rather than a convenience: the subscription has to be
            // fetched before there is any node to fetch it through, and the
            // kernel's connections to the proxy servers are the tunnel's own
            // upstream — they cannot be carried by what they carry. Sockets are
            // protected as well, so the guarantee does not rest on the exclusion
            // being honoured.
            builder.addDisallowedApplication(getPackageName());
        } catch (android.content.pm.PackageManager.NameNotFoundException error) {
            // Entry DNS must use the same physical network as the protected sockets.
            return "无法从 VPN 中排除本应用，已停止建立隧道：" + error.getMessage();
        }
        ParcelFileDescriptor established = builder.establish();
        if (established == null) {
            return "系统拒绝建立隧道：可能是另一个 VPN 正在运行，或授权已被撤销";
        }
        // Rust duplicates a borrowed descriptor for packet I/O. Go takes ownership.
        tunnelFd = BuildConfig.SMARTVPN_RUST_CORE_ENABLED
                ? established.getFd() : established.detachFd();
        tunnel = established;
        android.util.Log.i("SmartVPN", "tunnel established, descriptor " + tunnelFd);
        try {
            watchNetworks();
        } catch (RuntimeException error) {
            // ConnectivityManager also reports callback quota failures as RuntimeException.
            IOException teardown = closeTunnel();
            String reason = "无法监听 VPN 网络变化：" + error;
            return teardown == null ? reason : reason + "；关闭隧道失败：" + teardown;
        }
        String report = describeTunnel();
        String refusal = CoreBridge.setTunnel(true, tunnelFd, report);
        if (refusal == null || refusal.isEmpty()) {
            updateNotification(BuildConfig.SMARTVPN_RUST_CORE_ENABLED ? "正在连接代理线路" : "已连接");
            return null;
        }
        String reason = readError(refusal);
        closeTunnel();
        return "隧道已建立，但本地服务无法使用它：" + reason;
    }

    // Establishing a VPN interface only hands off the descriptor. Rust confirms
    // the live route independently, after the chain has forwarded HTTPS.
    boolean tunnelStatus(int fd, boolean forwarding) {
        return new android.os.Handler(getMainLooper()).post(() -> {
            if (tunnel != null && tunnelFd == fd) {
                updateNotification(forwarding ? "已连接" : "代理链异常，VPN 仍开启");
            }
        });
    }

    /**
     * describeTunnel reads back what the system made: the interface, the routes
     * on it and the resolver it points at. The checks page reports these as the
     * system's answers, which is what they are.
     *
     * <p>It is read on demand rather than remembered from a callback. The system
     * describes a tunnel in more than one step — the interface appears before
     * the routes are on it — so a description taken once, when it is
     * established, can say there are no routes while the tunnel is carrying
     * everything, which is the wrong thing for a checks page to believe.
     */
    String describeTunnel() {
        JSONObject report = new JSONObject();
        try {
            LinkProperties properties = activeProperties();
            report.put("interface", properties == null || properties.getInterfaceName() == null
                    ? "" : properties.getInterfaceName());
            JSONArray routes = new JSONArray();
            JSONArray dns = new JSONArray();
            if (properties != null) {
                for (RouteInfo route : properties.getRoutes()) {
                    routes.put(route.getDestination().toString());
                }
                for (java.net.InetAddress server : properties.getDnsServers()) {
                    dns.put(server.getHostAddress());
                }
            }
            report.put("uplinkGeneration", uplinkGeneration);
            report.put("uplinkType", physicalTransport);
            report.put("routes", routes);
            report.put("dns", dns);
            android.util.Log.w("SmartVPN", "tunnel network: interface " + report.optString("interface")
                    + ", routes " + routes + ", dns " + dns);
        } catch (Exception error) {
            android.util.Log.w("SmartVPN", "could not describe the tunnel: " + error);
        }
        return report.toString();
    }

    private LinkProperties activeProperties() {
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        if (manager == null) {
            return null;
        }
        for (Network network : manager.getAllNetworks()) {
            NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
            if (capabilities == null
                    || !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                continue;
            }
            LinkProperties properties = manager.getLinkProperties(network);
            if (properties != null && properties.getInterfaceName() != null
                    && properties.getInterfaceName().startsWith("tun")) {
                return properties;
            }
        }
        return null;
    }

    /**
     * reportTunnel hands the Go side what the system made of this tunnel: the
     * interface, the routes on it and the resolver it points at.
     *
     * <p>It is called again whenever the network changes, rather than once when
     * the tunnel is established, because the tunnel is not fully described the
     * moment it exists: the system registers the VPN network a moment later, and
     * a report taken too early says there are no routes — which is exactly the
     * wrong thing for a checks page to believe.
     */
    private void reportTunnel() {
        if (tunnel == null) {
            return;
        }
        android.util.Log.i("SmartVPN", "reporting tunnel, descriptor " + tunnelFd);
        String refusal = CoreBridge.setTunnel(true, tunnelFd, describeTunnel());
        if (refusal != null && !refusal.isEmpty()) {
            android.util.Log.e("SmartVPN", "network update rejected: " + readError(refusal));
        }
    }

    /**
     * watchNetworks watches the tunnel's own network, so that what the system
     * made of it can be reported as it becomes known.
     *
     * <p>Nothing here sets the tunnel's underlying network. Android picks that
     * itself when it is left alone, and picks it better: the app's own view of
     * the default network is not the tunnel's view of the network it rides on,
     * and naming the wrong one binds protected sockets to a network that cannot
     * carry them — every connection to a proxy server then waits for a timeout.
     */
    private void watchNetworks() {
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        if (manager == null) throw new IllegalStateException("ConnectivityManager unavailable");
        if (BuildConfig.SMARTVPN_RUST_CORE_ENABLED) {
            watchPhysicalDefault(manager);
        }
        NetworkRequest tunnelRequest = new NetworkRequest.Builder()
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                .build();
        ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                if (vpnCallback == this) reportTunnel();
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
                if (vpnCallback == this) reportTunnel();
            }
        };
        manager.registerNetworkCallback(tunnelRequest, callback, networkHandler);
        vpnCallback = callback;
    }

    private static String transportName(NetworkCapabilities caps) {
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "wifi";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "cellular";
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return "ethernet";
        return "unknown";
    }

    private void watchPhysicalDefault(ConnectivityManager manager) {
        // Even a VPN owner excluded by UID can receive the VPN in its default
        // callback. Track the best physical network without requesting or pinning one.
        Network initial = manager.getActiveNetwork();
        NetworkCapabilities initialCaps = initial == null ? null : manager.getNetworkCapabilities(initial);
        boolean physical = initialCaps != null
                && initialCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                && initialCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
        physicalTransport = physical ? transportName(initialCaps) : "unknown";
        ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
            private Network current = physical ? initial : null;
            private boolean observed = physical;
            @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                if (adaptiveNetworkCallback != this || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                        || network.equals(current)) return;
                current = network;
                physicalTransport = transportName(caps);
                if (!observed) {
                    observed = true;
                    reportTunnel();
                    return;
                }
                networkHandler.removeCallbacks(uplinkChanged);
                networkHandler.postDelayed(uplinkChanged, 200);
            }
            @Override public void onLost(Network network) {
                if (network.equals(current)) {
                    current = null;
                    networkHandler.removeCallbacks(uplinkChanged);
                }
            }
        };
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            NetworkRequest request = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            manager.registerBestMatchingNetworkCallback(request, callback, networkHandler);
        } else {
            manager.registerDefaultNetworkCallback(callback, networkHandler);
        }
        adaptiveNetworkCallback = callback;
    }

    private void unwatchNetworks() {
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        networkHandler.removeCallbacks(uplinkChanged);
        if (manager != null && adaptiveNetworkCallback != null) {
            try {
                manager.unregisterNetworkCallback(adaptiveNetworkCallback);
            } catch (RuntimeException error) {
                android.util.Log.w("SmartVPN", "could not unregister uplink callback", error);
            }
        }
        adaptiveNetworkCallback = null;
        if (manager == null || vpnCallback == null) {
            return;
        }
        try {
            manager.unregisterNetworkCallback(vpnCallback);
        } catch (Exception error) {
            android.util.Log.w("SmartVPN", "could not stop watching the tunnel: " + error);
        }
        vpnCallback = null;
    }

    /** protectSocket is called by the kernel for every socket it dials. */
    boolean protectSocket(int fd) {
        return protect(fd);
    }

    @Override
    public void onRevoke() {
        // Android may invoke this on a Binder thread. The framework's default
        // implementation stops the revoked service. onDestroy releases its
        // descriptors on the main thread.
        android.util.Log.i("SmartVPN", "the system revoked the tunnel");
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        if (running == this) running = null;
        IOException failure = closeTunnel();
        CoreBridge.detachService(this);
        super.onDestroy();
        answerStop(failure);
    }

    private IOException closeTunnel() {
        unwatchNetworks();
        IOException failure = null;
        if (tunnel != null) {
            android.util.Log.i("SmartVPN", "closing tunnel, descriptor " + tunnelFd);
            try (ParcelFileDescriptor descriptor = tunnel) {
                String refusal = CoreBridge.setTunnel(false, 0, "{}");
                if (refusal != null && !refusal.isEmpty()) {
                    throw new IOException(readError(refusal));
                }
            } catch (IOException error) {
                failure = error;
                android.util.Log.e("SmartVPN", "could not close the tunnel", error);
            }
            tunnel = null;
            tunnelFd = 0;
        }
        return failure;
    }

    private void answerStop(IOException failure) {
        CompletableFuture<Void> stopped = pendingStop;
        pendingStop = null;
        if (stopped != null) {
            if (failure == null) stopped.complete(null);
            else stopped.completeExceptionally(failure);
        }
    }

    private void answer(boolean established, String message) {
        Listener listener = pending;
        pending = null;
        if (listener != null) {
            listener.onTunnel(established, message);
        }
    }

    // ------------------------------------------------------------ notification

    private void createChannel() {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager == null) {
            return;
        }
        NotificationChannel channel = new NotificationChannel(CHANNEL_ID, "连接状态",
                NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("SmartVPN 的连接状态");
        manager.createNotificationChannel(channel);
    }

    private Notification notification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent content = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_IMMUTABLE);

        Intent stop = new Intent(this, SmartVpnService.class).setAction(ACTION_STOP);
        PendingIntent disconnect = PendingIntent.getService(this, 1, stop,
                PendingIntent.FLAG_IMMUTABLE);

        return new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("SmartVPN")
                .setContentText(text)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentIntent(content)
                .addAction(new Notification.Action.Builder(null, "断开", disconnect).build())
                .setOngoing(true)
                .build();
    }

    private void updateNotification(String text) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.notify(NOTIFICATION_ID, notification(text));
        }
    }

    /** readError pulls the reason out of the bootstrap record the core answers with. */
    private static String readError(String json) {
        try {
            String error = new JSONObject(json).optString("error", "");
            return error.isEmpty() ? json : error;
        } catch (Exception ignored) {
            return json;
        }
    }

    /** startService is what the window calls to bring the tunnel up. */
    static void start(Context context, Listener listener) {
        setListener(listener);
        Intent intent = new Intent(context, SmartVpnService.class).setAction(ACTION_START);
        // A foreground service has to be started as one from Android 8 on, and
        // from Android 12 starting one from the background is refused; both are
        // handled by asking for it the way the platform wants.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent);
        } else {
            context.startService(intent);
        }
    }

    static CompletableFuture<Void> stop(Context context, Runnable onStopped) {
        SmartVpnService current = running;
        if (current == null || current.tunnel == null) {
            onStopped.run();
            return CompletableFuture.completedFuture(null);
        }
        if (current.pendingStop == null) {
            context.startService(new Intent(context, SmartVpnService.class).setAction(ACTION_STOP));
            current.pendingStop = new CompletableFuture<>();
        }
        return current.pendingStop.thenRun(onStopped);
    }
}
