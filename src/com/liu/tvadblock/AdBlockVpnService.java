package com.liu.tvadblock;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Socket;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Local VPN ad blocker with two tunnel shapes:
 *
 *  - DNS modes (智能拦截 / 普通（会漏广告） / 标准): only DNS traffic enters
 *    the tunnel (routes are just the two virtual DNS addresses) and
 *    ad/tracking domains are sinkholed. Other traffic is untouched.
 *  - 全拦强力 (v3.0, default): all traffic enters the tunnel and is
 *    forwarded by {@link FullTunnel}, which inspects the SNI/Host of
 *    actual TCP connections and resets ad connections even when the
 *    app bypassed DNS. UDP is dropped except DNS/NTP.
 *
 * Switching between the two shapes restarts the tunnel for real.
 * Stopping the service closes the TUN interface, which removes all
 * routes and virtual DNS servers, restoring normal networking.
 */
public class AdBlockVpnService extends VpnService {

    public static final String ACTION_START = "com.liu.tvadblock.START";
    public static final String ACTION_STOP = "com.liu.tvadblock.STOP";
    public static final String ACTION_SET_MODE = "com.liu.tvadblock.SET_MODE";
    /** Watchdog alarm delivered straight to the service (v3.6):
     *  some TVs (MIUI) gate manifest broadcast receivers behind an
     *  autostart whitelist, so a broadcast watchdog never fires;
     *  an exact-alarm foreground-service PendingIntent is a
     *  different delivery path. */
    public static final String ACTION_WATCHDOG_TICK =
            "com.liu.tvadblock.WATCHDOG_TICK";
    /** Bounded self-check retry, also delivered straight to the
     *  service (v3.7) for the same reason as the watchdog tick;
     *  the attempt count is in BootReceiver.EXTRA_ATTEMPT. */
    public static final String ACTION_RETRY_TICK =
            "com.liu.tvadblock.RETRY_TICK";
    public static final String EXTRA_MODE = "mode";

    public static final String PREFS = "tvadblock";
    public static final String KEY_MODE = "mode";
    public static final String KEY_ENABLED = "enabled";
    /** 开机自动启动 switch; absent means on (default). */
    public static final String KEY_AUTO_START = "auto_start";
    public static final String KEY_TOTAL = "total";
    public static final String KEY_BLOCKED = "blocked";
    public static final String KEY_LEARNED_BLOCK = "learned_block";
    public static final String KEY_LEARNED_ALLOW = "learned_allow";
    public static final String KEY_SMART_DEFAULTED = "smart_defaulted";
    public static final String KEY_FULL_DEFAULTED = "full_defaulted";
    /** Last auto-start attempt, shown on the main screen. */
    public static final String KEY_LAST_AUTO_AT = "last_auto_at";
    public static final String KEY_LAST_AUTO_ACTION = "last_auto_action";
    public static final String KEY_LAST_AUTO_RESULT = "last_auto_result";
    public static final String KEY_LAST_STARTED_AT = "last_started_at";
    public static final String KEY_RETRY_ATTEMPT = "retry_attempt";
    /** Last seen system always-on VPN state, shown on the main screen. */
    public static final String KEY_ALWAYS_ON = "always_on";
    /** Last watchdog tick that actually reached the app (v3.6). */
    public static final String KEY_LAST_TICK_AT = "last_tick_at";

    private static final String[] UPSTREAMS = {
            "223.5.5.5", "114.114.114.114", "119.29.29.29", "8.8.8.8"
    };
    private static final int UPSTREAM_TIMEOUT_MS = 2000;

    // Live state read by MainActivity (same process).
    public static volatile boolean running = false;
    public static volatile boolean ipv6Active = false;
    public static volatile String lastError = "";
    public static volatile int currentMode = Blocklist.MODE_FULL;
    public static final AtomicLong totalCount = new AtomicLong(0);
    public static final AtomicLong blockedCount = new AtomicLong(0);
    /** UDP packets dropped in 全拦强力 mode (QUIC / HCDN / P2P). */
    public static final AtomicLong udpDroppedCount = new AtomicLong(0);
    /** One recent DNS query, for the screen and for learning. */
    private static final class QueryEntry {
        final String domain;
        final long timeMs;
        final boolean blocked;
        QueryEntry(String domain, long timeMs, boolean blocked) {
            this.domain = domain;
            this.timeMs = timeMs;
            this.blocked = blocked;
        }
    }

    private static final Deque<QueryEntry> recentEntries = new ArrayDeque<>();
    private static volatile Set<String> learnedBlock = new HashSet<>();
    private static volatile Set<String> learnedAllow = new HashSet<>();

    /**
     * Address -> hosts it was resolved for (host -> expiry ms),
     * learned from upstream DNS answers on this TV only. Lets a
     * no-SNI connection be judged by address after the user has
     * reported an ad from that host. An address shared with any
     * allowed host is never blocked by address alone; SNI decides.
     */
    private static final Map<String, Map<String, Long>> ipHosts =
            new HashMap<>();
    private static final int MAX_IP_HOSTS = 2000;

    /** Live service instance, for tunnelAlive() checks from the
     *  revival/guardian/job layers (same process). */
    private static volatile AdBlockVpnService instance;

    private ParcelFileDescriptor tun;
    private FileOutputStream tunOut;
    private Thread readerThread;
    private ExecutorService workers;
    private FullTunnel engine;
    /** Mode the live tunnel was built for; -1 when not running. */
    private volatile int tunnelMode = -1;
    /** Incremented on every tunnel teardown so stale reader/engine
     *  callbacks from a previous tunnel cannot disturb the new one. */
    private volatile int generation = 0;
    private volatile boolean stopping = false;

    public static synchronized List<String> recentBlockedList() {
        List<String> out = new ArrayList<>();
        for (QueryEntry e : recentEntries) {
            if (e.blocked) out.add(e.domain);
        }
        return out;
    }

    public static synchronized List<String> recentQueriesList() {
        List<String> out = new ArrayList<>();
        for (QueryEntry e : recentEntries) out.add(e.domain);
        return out;
    }

    private static synchronized void recordQuery(String domain, boolean blocked) {
        // Keep the latest sighting of each domain, newest first.
        java.util.Iterator<QueryEntry> it = recentEntries.iterator();
        while (it.hasNext()) {
            if (it.next().domain.equals(domain)) it.remove();
        }
        recentEntries.addFirst(
                new QueryEntry(domain, System.currentTimeMillis(), blocked));
        while (recentEntries.size() > 80) recentEntries.removeLast();
    }

    private static synchronized void rememberIpHost(byte[] addr,
                                                    String host,
                                                    long ttlSeconds) {
        if (addr == null || host == null || host.isEmpty()) return;
        long ttlMs = Math.min(Math.max(ttlSeconds, 60L), 3600L) * 1000L;
        String ip = IpPacket.addrToString(addr);
        Map<String, Long> hosts = ipHosts.get(ip);
        if (hosts == null) {
            if (ipHosts.size() >= MAX_IP_HOSTS) {
                Iterator<String> it = ipHosts.keySet().iterator();
                if (it.hasNext()) { it.next(); it.remove(); }
            }
            hosts = new HashMap<>();
            ipHosts.put(ip, hosts);
        }
        hosts.put(Blocklist.normalize(host),
                System.currentTimeMillis() + ttlMs);
    }

    /** See FullTunnel.HostDecider.blockedHostForIp. */
    static synchronized String blockedHostForIp(byte[] addr) {
        if (addr == null) return null;
        Map<String, Long> hosts = ipHosts.get(IpPacket.addrToString(addr));
        if (hosts == null || hosts.isEmpty()) return null;
        long now = System.currentTimeMillis();
        String blockedHost = null;
        Iterator<Map.Entry<String, Long>> it = hosts.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Long> e = it.next();
            if (e.getValue() < now) { it.remove(); continue; }
            if (Blocklist.isBlocked(e.getKey(), Blocklist.MODE_FULL,
                    learnedBlock, learnedAllow)) {
                blockedHost = e.getKey();
            } else {
                // Shared with an allowed host: address alone must
                // not block; SNI/Host inspection decides per flow.
                return null;
            }
        }
        return blockedHost;
    }

    // ------------------------------------------------------------------
    // On-device learning from user feedback. Learned hosts live only
    // in this app's private preferences on the TV; nothing is sent
    // anywhere.
    // ------------------------------------------------------------------
    public static synchronized void loadLearned(android.content.Context ctx) {
        SharedPreferences prefs = ctx.getSharedPreferences(PREFS,
                android.content.Context.MODE_PRIVATE);
        learnedBlock = new HashSet<>(
                prefs.getStringSet(KEY_LEARNED_BLOCK, new HashSet<String>()));
        learnedAllow = new HashSet<>(
                prefs.getStringSet(KEY_LEARNED_ALLOW, new HashSet<String>()));
    }

    private static synchronized void persistLearned(android.content.Context ctx) {
        ctx.getSharedPreferences(PREFS, android.content.Context.MODE_PRIVATE)
                .edit()
                .putStringSet(KEY_LEARNED_BLOCK, new HashSet<>(learnedBlock))
                .putStringSet(KEY_LEARNED_ALLOW, new HashSet<>(learnedAllow))
                .apply();
    }

    public static synchronized int learnedBlockCount() {
        return learnedBlock.size();
    }

    public static synchronized int learnedAllowCount() {
        return learnedAllow.size();
    }

    /**
     * User pressed "刚才有广告": learn the most ad-like hosts queried
     * in the last 5 minutes that were let through. Returns the hosts
     * newly learned (empty when nothing looked like an ad host).
     */
    public static synchronized List<String> learnFromRecentAd(
            android.content.Context ctx) {
        loadLearned(ctx);
        long cutoff = System.currentTimeMillis() - 5 * 60 * 1000L;
        List<QueryEntry> candidates = new ArrayList<>();
        for (QueryEntry e : recentEntries) {
            if (e.timeMs < cutoff || e.blocked) continue;
            if (learnedBlock.contains(e.domain)) continue;
            if (Blocklist.isLearnCandidate(e.domain)) candidates.add(e);
        }
        Collections.sort(candidates, new Comparator<QueryEntry>() {
            @Override public int compare(QueryEntry a, QueryEntry b) {
                int byScore = Blocklist.suspicionScore(b.domain)
                        - Blocklist.suspicionScore(a.domain);
                if (byScore != 0) return byScore;
                return b.timeMs > a.timeMs ? 1 : -1;
            }
        });
        List<String> added = new ArrayList<>();
        for (QueryEntry e : candidates) {
            if (added.size() >= 5) break;
            learnedBlock.add(e.domain);
            learnedAllow.remove(e.domain);
            added.add(e.domain);
        }
        if (!added.isEmpty()) persistLearned(ctx);
        return added;
    }

    /**
     * User pressed "视频打不开": rescue the hosts blocked in the
     * last 15 minutes so playback can recover. Returns rescued hosts.
     */
    public static synchronized List<String> rescueRecentBlocked(
            android.content.Context ctx) {
        loadLearned(ctx);
        long cutoff = System.currentTimeMillis() - 15 * 60 * 1000L;
        List<String> added = new ArrayList<>();
        for (QueryEntry e : recentEntries) {
            if (added.size() >= 5) break;
            if (e.timeMs < cutoff || !e.blocked) continue;
            if (learnedAllow.contains(e.domain)) continue;
            learnedAllow.add(e.domain);
            learnedBlock.remove(e.domain);
            added.add(e.domain);
        }
        if (!added.isEmpty()) persistLearned(ctx);
        return added;
    }

    public static synchronized void clearLearned(android.content.Context ctx) {
        learnedBlock = new HashSet<>();
        learnedAllow = new HashSet<>();
        persistLearned(ctx);
    }

    /**
     * Whether the tunnel behind the running flag is really up
     * (v3.8). The flag alone can outlive the tunnel — reader
     * thread dead, TUN fd closed, engine stopped — and every
     * check that trusted it reported 正在拦截 while ads passed.
     * Checks consult this and rebuild a zombie tunnel instead.
     */
    public static boolean tunnelAlive() {
        AdBlockVpnService service = instance;
        return service != null && service.tunnelAliveInternal();
    }

    private boolean tunnelAliveInternal() {
        boolean tunFdValid = false;
        try {
            tunFdValid = tun != null
                    && tun.getFileDescriptor() != null
                    && tun.getFileDescriptor().valid();
        } catch (Exception ignored) {
        }
        Thread reader = readerThread;
        boolean engineExpected = tunnelMode == Blocklist.MODE_FULL;
        FullTunnel eng = engine;
        return AutoStartPolicy.tunnelLooksAlive(
                running, tunFdValid,
                reader != null && reader.isAlive(),
                engineExpected,
                eng != null && eng.isRunning());
    }

    /**
     * Persist the live counters without ever rolling them back
     * (v3.8). startVpn reloads counters from preferences, so a
     * same-process restart (zombie rebuild, opening the app)
     * would lose everything counted since the last periodic
     * persist; a fresh process has zeroed counters and must not
     * erase the saved totals. Taking the max covers both.
     */
    public static void snapshotCounts(android.content.Context ctx) {
        SharedPreferences prefs = ctx.getSharedPreferences(
                PREFS, android.content.Context.MODE_PRIVATE);
        long total = Math.max(prefs.getLong(KEY_TOTAL, 0),
                totalCount.get());
        long blocked = Math.max(prefs.getLong(KEY_BLOCKED, 0),
                blockedCount.get());
        prefs.edit().putLong(KEY_TOTAL, total)
                .putLong(KEY_BLOCKED, blocked).apply();
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        // Any service creation is a chance to re-arm the watchdog
        // chain (v3.8); scheduleWatchdog itself checks the user
        // has not turned protection/auto-start off.
        BootReceiver.scheduleWatchdog(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        instance = this;
        String action = intent != null ? intent.getAction() : ACTION_START;
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        boolean alwaysOn = Build.VERSION.SDK_INT >= 29 && isAlwaysOn();
        if (intent == null
                && !prefs.getBoolean(KEY_ENABLED, false)
                && !alwaysOn) {
            // System restarted a service the user had turned off.
            stopSelf();
            return START_NOT_STICKY;
        }
        prefs.edit().putBoolean(KEY_ALWAYS_ON, alwaysOn).apply();

        boolean isWatchdogTick = ACTION_WATCHDOG_TICK.equals(action);
        boolean isRetryTick = ACTION_RETRY_TICK.equals(action);
        if (isWatchdogTick || isRetryTick) {
            String tickLabel = isRetryTick ? "自检重试" : "定时自检";
            int attempt = intent != null
                    ? intent.getIntExtra(BootReceiver.EXTRA_ATTEMPT, 1)
                    : 1;
            prefs.edit().putLong(KEY_LAST_TICK_AT,
                    System.currentTimeMillis()).apply();
            boolean wantOn = prefs.getBoolean(KEY_ENABLED, false)
                    && prefs.getBoolean(KEY_AUTO_START, true);
            if (!wantOn) {
                // Alarm raced a manual stop. Satisfy the
                // foreground-service contract, then go away;
                // never turn protection back on by ourselves.
                BootReceiver.cancelRetry(this);
                BootReceiver.cancelWatchdog(this);
                satisfyForegroundContract();
                if (!running) stopSelf();
                return START_NOT_STICKY;
            }
            // Tick arrival re-arms the next tick first (v3.8), so
            // whatever happens below cannot end the chain.
            BootReceiver.scheduleWatchdog(this);
            if (running && tunnelAliveInternal()) {
                updateNotification();
                return START_STICKY;
            }
            if (running) {
                // Zombie: flag says intercepting, tunnel is dead.
                // Tear the remains down and fall through to a
                // real rebuild instead of trusting the flag.
                snapshotCounts(this);
                stopTunnelInternal();
            }
            if (prepare(this) != null) {
                // No VPN permission (revoked, or another VPN took
                // over): establishing would fail. Record it, keep
                // the watchdog checking in case permission returns,
                // and do not leave a foreground service hanging.
                prefs.edit()
                        .putLong(KEY_LAST_AUTO_AT,
                                System.currentTimeMillis())
                        .putString(KEY_LAST_AUTO_ACTION, tickLabel)
                        .putString(KEY_LAST_AUTO_RESULT,
                                "没拿到连接许可，打开软件按开启")
                        .apply();
                satisfyForegroundContract();
                stopSelf();
                return START_NOT_STICKY;
            }
            if (isRetryTick) {
                // Arm the next bounded retry before starting, as
                // ensureProtection did: a successful start cancels
                // it (startVpn), a failed one replaces it with the
                // recovery retry. Attempt counting is unchanged.
                BootReceiver.scheduleRetry(this, attempt + 1);
            }
            // Not running: fall through to the normal start path,
            // and leave a breadcrumb that the tick restored it.
            prefs.edit()
                    .putLong(KEY_LAST_AUTO_AT, System.currentTimeMillis())
                    .putString(KEY_LAST_AUTO_ACTION, tickLabel)
                    .putString(KEY_LAST_AUTO_RESULT,
                            "发现没在拦截，已自动恢复")
                    .apply();
        }

        if (ACTION_STOP.equals(action)) {
            prefs.edit().putBoolean(KEY_ENABLED, false)
                    .putInt(KEY_RETRY_ATTEMPT, 0).commit();
            lastError = "";
            BootReceiver.cancelRetry(this);
            BootReceiver.cancelWatchdog(this);
            stopVpn();
            stopSelf();
            return START_NOT_STICKY;
        }

        int mode = prefs.getInt(KEY_MODE, Blocklist.MODE_FULL);
        if (intent != null && intent.hasExtra(EXTRA_MODE)) {
            mode = intent.getIntExtra(EXTRA_MODE, mode);
        }
        if (!prefs.contains(KEY_FULL_DEFAULTED)) {
            // First run of v3.0: default to 全拦强力 once, even if an
            // older version saved another mode. The user can switch
            // back with the mode button at any time.
            mode = Blocklist.MODE_FULL;
            prefs.edit().putBoolean(KEY_FULL_DEFAULTED, true)
                    .putBoolean(KEY_SMART_DEFAULTED, true).apply();
        } else if (!prefs.contains(KEY_SMART_DEFAULTED)) {
            mode = Blocklist.MODE_SMART;
            prefs.edit().putBoolean(KEY_SMART_DEFAULTED, true).apply();
        }
        loadLearned(this);
        currentMode = mode;
        prefs.edit().putInt(KEY_MODE, mode).putBoolean(KEY_ENABLED, true).commit();

        if (running && !tunnelAliveInternal()) {
            // Zombie tunnel (v3.8): rebuild for real instead of
            // reporting 正在拦截 over a dead tunnel. This is the
            // path the revival listener / guardian / boot
            // receiver land on through ensureProtection.
            snapshotCounts(this);
            stopTunnelInternal();
            return startVpn() ? START_STICKY : START_NOT_STICKY;
        }
        if (running) {
            // Service start re-arms the watchdog chain (v3.8).
            BootReceiver.scheduleWatchdog(this);
            boolean shapeChange = (tunnelMode == Blocklist.MODE_FULL)
                    != (mode == Blocklist.MODE_FULL);
            if (shapeChange) {
                // DNS-only <-> full tunnel: rebuild the tunnel for
                // real. The old TUN is closed first, so even if the
                // new tunnel fails to establish, the TV is back on
                // normal networking and the error is shown plainly.
                stopTunnelInternal();
                return startVpn() ? START_STICKY : START_NOT_STICKY;
            }
            // DNS-mode switches match per query against currentMode,
            // so they take effect on the next query, no restart.
            updateNotification();
            return START_STICKY;
        }
        return startVpn() ? START_STICKY : START_NOT_STICKY;
    }

    /**
     * Protection dropped or failed to start while the user had left
     * it on: schedule a bounded self-check retry instead of staying
     * down until someone opens the app. Manual stop and a revoked
     * permission never come through here.
     */
    private void scheduleRecoveryRetry(String reason) {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        if (!prefs.getBoolean(KEY_ENABLED, false)
                || !prefs.getBoolean(KEY_AUTO_START, true)) {
            return;
        }
        int attempt = prefs.getInt(KEY_RETRY_ATTEMPT, 0) + 1;
        if (AutoStartPolicy.retryDelayMs(attempt) < 0) {
            prefs.edit()
                    .putLong(KEY_LAST_AUTO_AT, System.currentTimeMillis())
                    .putString(KEY_LAST_AUTO_ACTION, "掉线自检")
                    .putString(KEY_LAST_AUTO_RESULT,
                            reason + "，定时自检会继续自动恢复")
                    .apply();
            // Quick retries are done, but the every-minute watchdog
            // keeps trying so the user never has to open the app.
            BootReceiver.scheduleWatchdog(this);
            return;
        }
        prefs.edit()
                .putInt(KEY_RETRY_ATTEMPT, attempt)
                .putLong(KEY_LAST_AUTO_AT, System.currentTimeMillis())
                .putString(KEY_LAST_AUTO_ACTION, "掉线自检")
                .putString(KEY_LAST_AUTO_RESULT, reason + "，稍后自动重试")
                .apply();
        BootReceiver.scheduleRetry(this, attempt);
        BootReceiver.scheduleWatchdog(this);
    }

    private boolean startVpn() {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        // Snapshot first (max, never rolls back) so a
        // same-process restart keeps the live counters (v3.8).
        snapshotCounts(this);
        totalCount.set(prefs.getLong(KEY_TOTAL, 0));
        blockedCount.set(prefs.getLong(KEY_BLOCKED, 0));
        stopping = false;
        lastError = "";
        final int gen = ++generation;
        boolean full = currentMode == Blocklist.MODE_FULL;

        // Try dual-stack first; some TVs have broken IPv6 stacks, so
        // fall back to IPv4-only instead of failing to start at all.
        tun = establish(true, full);
        ipv6Active = tun != null;
        if (tun == null) {
            tun = establish(false, full);
        }
        if (tun == null) {
            running = false;
            tunnelMode = -1;
            lastError = full
                    ? "全拦强力开启失败，请换智能拦截再开启"
                    : "开启失败：系统没有建立连接，请再按一次开启";
            // Keep KEY_ENABLED: a failure is not the user turning it off.
            // We may have been started with startForegroundService;
            // satisfy that contract before stopping so the system
            // does not kill the app for not going foreground.
            try {
                startForegroundCompat();
                stopForeground(true);
            } catch (Exception ignored) {
            }
            scheduleRecoveryRetry("开启没成功");
            stopSelf();
            return false;
        }
        tunOut = new FileOutputStream(tun.getFileDescriptor());
        workers = Executors.newCachedThreadPool();

        if (full) {
            try {
                engine = createEngine(gen);
                engine.start();
            } catch (Exception e) {
                // Never leave a full-route tunnel up with no forwarder:
                // that would cut the TV off the network.
                engine = null;
                running = false;
                tunnelMode = -1;
                lastError = "全拦强力开启失败，请换智能拦截再开启";
                // Keep KEY_ENABLED: a failure is not the user turning it off.
                stopTunnelInternal();
                try {
                    startForegroundCompat();
                    stopForeground(true);
                } catch (Exception ignored) {
                }
                scheduleRecoveryRetry("开启没成功");
                stopSelf();
                return false;
            }
        }

        tunnelMode = currentMode;
        // Start the reader before raising the running flag, so
        // tunnelAlive() never sees running=true with a not-yet-
        // started (or previous tunnel's dead) reader thread.
        readerThread = new Thread(new Runnable() {
            @Override public void run() { readLoop(gen); }
        }, "tvadblock-tun");
        readerThread.setDaemon(true);
        readerThread.start();
        running = true;
        BootReceiver.cancelRetry(this);
        BootReceiver.scheduleWatchdog(this);
        long nowMs = System.currentTimeMillis();
        SharedPreferences.Editor success = prefs.edit()
                .putInt(KEY_RETRY_ATTEMPT, 0)
                .putLong(KEY_LAST_STARTED_AT, nowMs);
        long lastAutoAt = prefs.getLong(KEY_LAST_AUTO_AT, 0);
        if (lastAutoAt > 0 && nowMs - lastAutoAt < 20 * 60 * 1000L) {
            success.putString(KEY_LAST_AUTO_RESULT, "启动成功，正在拦截");
        }
        success.apply();
        startForegroundCompat();
        return true;
    }

    private FullTunnel createEngine(final int gen) {
        return new FullTunnel(
                new FullTunnel.TunWriter() {
                    @Override public void write(byte[] packet) {
                        if (gen == generation) writeToTun(packet);
                    }
                },
                new FullTunnel.Protector() {
                    @Override public boolean protect(Socket socket) {
                        return AdBlockVpnService.this.protect(socket);
                    }
                    @Override public boolean protect(DatagramSocket socket) {
                        return AdBlockVpnService.this.protect(socket);
                    }
                },
                new FullTunnel.DnsHandler() {
                    @Override public byte[] processDns(byte[] dns) {
                        return AdBlockVpnService.this.processDns(dns);
                    }
                },
                new FullTunnel.HostDecider() {
                    @Override public boolean isBlocked(String host) {
                        return Blocklist.isBlocked(host, Blocklist.MODE_FULL,
                                learnedBlock, learnedAllow);
                    }
                    @Override public String blockedHostForIp(byte[] addr) {
                        return AdBlockVpnService.blockedHostForIp(addr);
                    }
                },
                new FullTunnel.Listener() {
                    @Override public void onHost(String host, boolean blocked) {
                        totalCount.incrementAndGet();
                        recordQuery(host, blocked);
                        if (blocked) {
                            blockedCount.incrementAndGet();
                            if (blockedCount.get() % 20 == 0) persistCounts();
                        }
                    }
                    @Override public void onIpBlocked(String ip) {
                        totalCount.incrementAndGet();
                        blockedCount.incrementAndGet();
                        recordQuery(ip + "（私有DNS）", true);
                        if (blockedCount.get() % 20 == 0) persistCounts();
                    }
                    @Override public void onUdpDropped() {
                        udpDroppedCount.incrementAndGet();
                    }
                    @Override public void onFailure() {
                        if (gen != generation) return;
                        // Forwarder died: tear the tunnel down so the
                        // TV returns to normal networking instead of
                        // being routed into a dead engine.
                        lastError = "全拦强力中断，请换智能拦截再开启";
                        // Keep KEY_ENABLED (see startVpn).
                        stopTunnelInternal();
                        persistCounts();
                        try { stopForeground(true); } catch (Exception ignored) {}
                        scheduleRecoveryRetry("拦截中断了");
                        stopSelf();
                    }
                });
    }

    private ParcelFileDescriptor establish(boolean withIpv6, boolean full) {
        try {
            Builder builder = new Builder();
            builder.setSession("电视去广告");
            builder.setMtu(full ? 1400 : 1500);
            if (full) {
                // Take over everything; FullTunnel forwards it.
                builder.addAddress("10.0.0.2", 30);
                builder.addDnsServer("10.0.0.1");
                builder.addRoute("0.0.0.0", 0);
                if (withIpv6) {
                    builder.addAddress("fd00:1::2", 126);
                    builder.addDnsServer("fd00:1::1");
                    builder.addRoute("::", 0);
                }
            } else {
                builder.addAddress("10.0.0.2", 32);
                builder.addDnsServer("10.0.0.1");
                builder.addRoute("10.0.0.1", 32);
                if (withIpv6) {
                    builder.addAddress("fd00:1::2", 128);
                    builder.addDnsServer("fd00:1::1");
                    builder.addRoute("fd00:1::1", 128);
                }
            }
            try {
                // Our own upstream/proxy sockets must never enter the
                // tunnel (that would loop). protect() is applied to
                // every socket as a second line of defence.
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {
            }
            if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false);
            builder.setBlocking(true);
            return builder.establish();
        } catch (Exception e) {
            return null;
        }
    }

    /** Close engine + TUN without touching foreground state. */
    private void stopTunnelInternal() {
        stopping = true;
        generation++;
        running = false;
        ipv6Active = false;
        tunnelMode = -1;
        if (engine != null) {
            engine.stop();
            engine = null;
        }
        if (workers != null) {
            workers.shutdownNow();
            workers = null;
        }
        readerThread = null;
        tunOut = null;
        if (tun != null) {
            try { tun.close(); } catch (IOException ignored) {}
            tun = null;
        }
    }

    private void stopVpn() {
        stopTunnelInternal();
        persistCounts();
        try { stopForeground(true); } catch (Exception ignored) {}
    }

    @Override
    public void onRevoke() {
        lastError = "连接被系统停掉了，定时自检会试着自动恢复";
        BootReceiver.cancelRetry(this);
        BootReceiver.scheduleWatchdog(this);
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putLong(KEY_LAST_AUTO_AT, System.currentTimeMillis())
                .putString(KEY_LAST_AUTO_ACTION, "系统停掉连接")
                .putString(KEY_LAST_AUTO_RESULT,
                        "连接许可被收回，定时自检会继续试")
                .apply();
        stopVpn();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        // The user swiped the app away (or the TV cleared recents)
        // while protection was left on: re-arm the self-check so a
        // later cleanup is still noticed and restored.
        SharedPreferences prefs = getSharedPreferences(
                PREFS, MODE_PRIVATE);
        if (prefs.getBoolean(KEY_ENABLED, false)
                && prefs.getBoolean(KEY_AUTO_START, true)) {
            BootReceiver.scheduleWatchdog(this);
        }
        super.onTaskRemoved(rootIntent);
    }

    @Override
    public void onDestroy() {
        if (instance == this) instance = null;
        stopVpn();
        // If the system tore the service down while the user had
        // left protection on, keep the watchdog armed so the next
        // tick restores it. A manual stop clears KEY_ENABLED
        // before stopSelf, so this never fights the user.
        SharedPreferences prefs = getSharedPreferences(
                PREFS, MODE_PRIVATE);
        if (prefs.getBoolean(KEY_ENABLED, false)
                && prefs.getBoolean(KEY_AUTO_START, true)) {
            BootReceiver.scheduleWatchdog(this);
        }
        super.onDestroy();
    }

    private void persistCounts() {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putLong(KEY_TOTAL, totalCount.get())
                .putLong(KEY_BLOCKED, blockedCount.get())
                .apply();
    }

    // ------------------------------------------------------------------
    // TUN read loop / packet handling
    // ------------------------------------------------------------------
    private void readLoop(final int gen) {
        byte[] buffer = new byte[65535];
        ParcelFileDescriptor fd = tun;
        if (fd == null) return;
        try (FileInputStream in = new FileInputStream(fd.getFileDescriptor())) {
            while (!stopping && gen == generation) {
                int len = in.read(buffer);
                if (len <= 0) {
                    if (stopping || gen != generation) break;
                    continue;
                }
                final byte[] packet = new byte[len];
                System.arraycopy(buffer, 0, packet, 0, len);
                FullTunnel eng = engine;
                if (eng != null) {
                    // Full mode: hand over synchronously so packet
                    // order into the engine queue is preserved.
                    eng.handlePacket(packet);
                } else {
                    ExecutorService pool = workers;
                    if (pool != null && !pool.isShutdown()) {
                        pool.execute(new Runnable() {
                            @Override public void run() { handlePacket(packet); }
                        });
                    }
                }
            }
        } catch (IOException e) {
            if (!stopping && gen == generation) {
                // TUN read died: remove routes/DNS entirely rather
                // than leaving the TV pointed at a dead tunnel.
                lastError = "连接中断，请关掉再重新开启";
                // Keep KEY_ENABLED (see startVpn).
                stopTunnelInternal();
                persistCounts();
                try { stopForeground(true); } catch (Exception ignored) {}
                scheduleRecoveryRetry("连接中断了");
                stopSelf();
            }
        }
    }

    private void handlePacket(byte[] packet) {
        try {
            int version = (packet[0] >> 4) & 0xF;
            if (version == 4) handleIpv4(packet);
            else if (version == 6) handleIpv6(packet);
        } catch (Exception ignored) {
            // A malformed packet must never kill the service.
        }
    }

    private void handleIpv4(byte[] p) throws IOException {
        if (p.length < 28) return;
        int ihl = (p[0] & 0xF) * 4;
        if (ihl < 20 || p.length < ihl + 8) return;
        if ((p[9] & 0xFF) != 17) return; // UDP only
        int udpOff = ihl;
        int dstPort = u16(p, udpOff + 2);
        if (dstPort != 53) return;
        int udpLen = u16(p, udpOff + 4);
        int dnsOff = udpOff + 8;
        int dnsLen = Math.min(udpLen - 8, p.length - dnsOff);
        if (dnsLen <= 0) return;

        byte[] dns = new byte[dnsLen];
        System.arraycopy(p, dnsOff, dns, 0, dnsLen);
        byte[] response = processDns(dns);
        if (response == null) return;

        byte[] out = new byte[ihl + 8 + response.length];
        System.arraycopy(p, 0, out, 0, ihl);
        // Swap src/dst addresses
        System.arraycopy(p, 16, out, 12, 4);
        System.arraycopy(p, 12, out, 16, 4);
        writeU16(out, 2, out.length);
        writeU16(out, 10, 0);
        writeU16(out, 10, checksum(out, 0, ihl));
        // UDP header: swap ports
        writeU16(out, udpOff, u16(p, udpOff + 2));
        writeU16(out, udpOff + 2, u16(p, udpOff));
        writeU16(out, udpOff + 4, 8 + response.length);
        writeU16(out, udpOff + 6, 0);
        System.arraycopy(response, 0, out, udpOff + 8, response.length);
        int udpChecksum = udpChecksum(out, 12, 4, udpOff, 8 + response.length);
        writeU16(out, udpOff + 6, udpChecksum == 0 ? 0xFFFF : udpChecksum);
        writeToTun(out);
    }

    private void handleIpv6(byte[] p) throws IOException {
        if (p.length < 48) return;
        if ((p[6] & 0xFF) != 17) return; // next header UDP (no ext headers)
        int udpOff = 40;
        int dstPort = u16(p, udpOff + 2);
        if (dstPort != 53) return;
        int udpLen = u16(p, udpOff + 4);
        int dnsOff = udpOff + 8;
        int dnsLen = Math.min(udpLen - 8, p.length - dnsOff);
        if (dnsLen <= 0) return;

        byte[] dns = new byte[dnsLen];
        System.arraycopy(p, dnsOff, dns, 0, dnsLen);
        byte[] response = processDns(dns);
        if (response == null) return;

        byte[] out = new byte[40 + 8 + response.length];
        System.arraycopy(p, 0, out, 0, 40);
        System.arraycopy(p, 24, out, 8, 16);
        System.arraycopy(p, 8, out, 24, 16);
        writeU16(out, 4, 8 + response.length);
        writeU16(out, udpOff, u16(p, udpOff + 2));
        writeU16(out, udpOff + 2, u16(p, udpOff));
        writeU16(out, udpOff + 4, 8 + response.length);
        writeU16(out, udpOff + 6, 0);
        System.arraycopy(response, 0, out, udpOff + 8, response.length);
        int udpChecksum = udpChecksum(out, 8, 16, udpOff, 8 + response.length);
        writeU16(out, udpOff + 6, udpChecksum == 0 ? 0xFFFF : udpChecksum);
        writeToTun(out);
    }

    private synchronized void writeToTun(byte[] packet) {
        FileOutputStream out = tunOut;
        if (out == null || stopping) return;
        try {
            out.write(packet);
            out.flush();
        } catch (IOException ignored) {
        }
    }

    /** Returns the DNS response to send back, or null to drop. */
    private byte[] processDns(byte[] dns) {
        DnsPacket.Question q = DnsPacket.parseQuestion(dns, dns.length);
        if (q == null) return null;
        totalCount.incrementAndGet();
        String domain = Blocklist.normalize(q.name);
        // HTTPS/SVCB records can carry encrypted SNI (ECH) and
        // private-DNS hints that hide the real host from inspection.
        // Answering NODATA makes apps fall back to plain A/AAAA,
        // where the host stays visible. Standard mode leaves them.
        if ((q.qtype == DnsPacket.TYPE_HTTPS
                || q.qtype == DnsPacket.TYPE_SVCB)
                && currentMode != Blocklist.MODE_STANDARD
                && !Blocklist.isLearnedAllowed(
                        domain, learnedBlock, learnedAllow)) {
            recordQuery(domain, true);
            blockedCount.incrementAndGet();
            if (blockedCount.get() % 20 == 0) persistCounts();
            return DnsPacket.buildBlockedResponse(dns, dns.length);
        }
        boolean blocked = Blocklist.isBlocked(
                domain, currentMode, learnedBlock, learnedAllow);
        recordQuery(domain, blocked);
        if (blocked) {
            blockedCount.incrementAndGet();
            if (blockedCount.get() % 20 == 0) persistCounts();
            return DnsPacket.buildBlockedResponse(dns, dns.length);
        }
        byte[] response = forwardUpstream(dns);
        if (response == null) return null;
        // CNAME cloaking: a first-party name aliasing to an ad host
        // is blocked at the alias, before the app ever connects.
        List<DnsPacket.Answer> answers =
                DnsPacket.parseAnswers(response, response.length);
        for (DnsPacket.Answer a : answers) {
            if (a.type == DnsPacket.TYPE_CNAME && a.target != null
                    && Blocklist.isBlockedCnameTarget(
                            a.target, learnedBlock, learnedAllow)) {
                String target = Blocklist.normalize(a.target);
                recordQuery(target, true);
                blockedCount.incrementAndGet();
                if (blockedCount.get() % 20 == 0) persistCounts();
                return DnsPacket.buildBlockedResponse(dns, dns.length);
            }
        }
        for (DnsPacket.Answer a : answers) {
            if (a.address != null) {
                rememberIpHost(a.address, domain, a.ttlSeconds);
                if (a.name != null) {
                    rememberIpHost(a.address, a.name, a.ttlSeconds);
                }
            }
        }
        return response;
    }

    private byte[] forwardUpstream(byte[] dns) {
        for (String upstream : UPSTREAMS) {
            DatagramSocket socket = null;
            try {
                socket = new DatagramSocket();
                // Keep our own traffic out of the tunnel (no loop).
                protect(socket);
                socket.setSoTimeout(UPSTREAM_TIMEOUT_MS);
                InetAddress addr = InetAddress.getByName(upstream);
                socket.send(new DatagramPacket(dns, dns.length, addr, 53));
                byte[] buf = new byte[4096];
                DatagramPacket resp = new DatagramPacket(buf, buf.length);
                socket.receive(resp);
                byte[] out = new byte[resp.getLength()];
                System.arraycopy(buf, 0, out, 0, resp.getLength());
                return out;
            } catch (IOException e) {
                // Try the next upstream resolver.
            } finally {
                if (socket != null) socket.close();
            }
        }
        // All upstreams failed: drop; the system resolver will retry,
        // and no fake answer is better than a wrong one.
        return null;
    }

    // ------------------------------------------------------------------
    // Checksums / helpers
    // ------------------------------------------------------------------
    private static int u16(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static void writeU16(byte[] b, int off, int v) {
        b[off] = (byte) ((v >> 8) & 0xFF);
        b[off + 1] = (byte) (v & 0xFF);
    }

    private static int checksum(byte[] b, int off, int len) {
        long sum = 0;
        for (int i = 0; i + 1 < len; i += 2) sum += u16(b, off + i);
        if ((len & 1) == 1) sum += (b[off + len - 1] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }

    /** UDP checksum with IPv4 (addrLen 4) or IPv6 (addrLen 16) pseudo-header. */
    private static int udpChecksum(byte[] packet, int srcAddrOff, int addrLen,
                                   int udpOff, int udpLen) {
        long sum = 0;
        for (int i = 0; i < addrLen; i += 2) {
            sum += u16(packet, srcAddrOff + i);            // src
            sum += u16(packet, srcAddrOff + addrLen + i);  // dst
        }
        sum += 17;        // protocol
        sum += udpLen;    // UDP length
        for (int i = 0; i + 1 < udpLen; i += 2) sum += u16(packet, udpOff + i);
        if ((udpLen & 1) == 1) sum += (packet[udpOff + udpLen - 1] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }

    // ------------------------------------------------------------------
    // Foreground notification
    // ------------------------------------------------------------------
    private void startForegroundCompat() {
        Notification notification = buildNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notification,
                    android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(1, notification);
        }
    }

    /** A tick arrived via startForegroundService but there is
     *  nothing to run: go foreground briefly so the system does
     *  not kill the app for breaking the contract, then step down. */
    private void satisfyForegroundContract() {
        try {
            startForegroundCompat();
            stopForeground(true);
        } catch (Exception ignored) {
        }
    }

    private void updateNotification() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null && running) nm.notify(1, buildNotification());
    }

    private Notification buildNotification() {
        String channelId = "tvadblock";
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null && nm.getNotificationChannel(channelId) == null) {
                nm.createNotificationChannel(new NotificationChannel(
                        channelId, "电视去广告", NotificationManager.IMPORTANCE_LOW));
            }
        }
        Intent open = new Intent(this, MainActivity.class);
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open, piFlags);
        String modeText = currentMode == Blocklist.MODE_FULL ? "全拦强力"
                : currentMode == Blocklist.MODE_SMART ? "智能拦截"
                : currentMode == Blocklist.MODE_STRONG ? "普通（会漏广告）" : "标准";
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, channelId)
                : new Notification.Builder(this);
        return builder
                .setContentTitle("电视去广告正在运行")
                .setContentText("当前模式：" + modeText + "，已拦截 "
                        + blockedCount.get() + " 个广告地址")
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }
}
