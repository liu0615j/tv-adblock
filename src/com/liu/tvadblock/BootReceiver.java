package com.liu.tvadblock;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;
import android.os.SystemClock;

/**
 * Keeps protection up without the user having to open the app.
 *
 * Three layers, because TVs differ and each layer alone has a hole:
 *  - Boot/wake broadcasts (BOOT_COMPLETED, vendor QUICKBOOT,
 *    MY_PACKAGE_REPLACED, TIME_SET, ...). A long standby wake often
 *    sends none of these to a manifest receiver.
 *  - Bounded self-check retries after a start attempt, in case the
 *    system was still booting or refused the background start.
 *  - A long-term watchdog: while the user has left protection on,
 *    an alarm checks every minute (plus a persisted 15-minute
 *    JobScheduler backup) and silently restarts the tunnel if the
 *    TV cleaned it up. This is what stops "open the video, see an
 *    ad, open this app once, ad gone" — the recovery happens
 *    before the user ever sees the ad.
 *  - The guardian service (v3.7, GuardianService): on TVs with no
 *    autostart/always-on page where even the watchdog ticks are
 *    gated, a system-bound accessibility service is awake at
 *    boot/wake and calls ensureProtection from there.
 *  - The revival listener (v3.8, RevivalListenerService): the
 *    Xiaomi standby firmware force-stops third-party apps,
 *    which kills every layer above and switches the guardian
 *    off. Notification access survives a force-stop and the
 *    system rebinds the listener itself, so its connected
 *    callback is the wake-up call that restores protection.
 *    It never reads notification content.
 *  - The sync revival (v3.9, RevivalSync): Xiaomi firmware
 *    hides the notification-access settings page, so the v3.8
 *    grant cannot be given on the TV itself. A sync adapter on
 *    the "settings" authority needs no settings page: the
 *    standby kill writes a setting, SyncManager runs the sync
 *    in the force-stopped app, and protection is restored.
 *    It syncs nothing.
 *
 * A manual stop or turning the 开机自动启动 switch off cancels
 * every layer; the watchdog never fights the user.
 */
public class BootReceiver extends BroadcastReceiver {

    public static final String ACTION_RETRY =
            "com.liu.tvadblock.RETRY_AUTOSTART";
    public static final String ACTION_WATCHDOG =
            "com.liu.tvadblock.WATCHDOG";
    public static final String EXTRA_ATTEMPT = "attempt";
    private static final int RETRY_REQUEST_CODE = 7311;
    private static final int WATCHDOG_REQUEST_CODE = 7312;

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        boolean isRetry = ACTION_RETRY.equals(action);
        boolean isWatchdog = ACTION_WATCHDOG.equals(action);
        if (!isRetry && !isWatchdog
                && !AutoStartPolicy.isBootAction(action)) return;
        int attempt = isRetry
                ? intent.getIntExtra(EXTRA_ATTEMPT, 1) : 0;
        ensureProtection(context, action, attempt, isWatchdog);
    }

    /**
     * One check: if protection should be on but is not, start it.
     * Shared by the broadcast receiver and the backup job service.
     * fromWatchdog checks run every minute, so they only record a
     * result when they actually had to restore protection; routine
     * "still running" checks stay silent.
     */
    public static void ensureProtection(Context context, String action,
                                        int attempt, boolean fromWatchdog) {
        SharedPreferences prefs = context.getSharedPreferences(
                AdBlockVpnService.PREFS, Context.MODE_PRIVATE);
        boolean enabled = prefs.getBoolean(AdBlockVpnService.KEY_ENABLED, false);
        boolean autoStart = prefs.getBoolean(AdBlockVpnService.KEY_AUTO_START, true);
        boolean hasPermission = VpnService.prepare(context) == null;

        if (!enabled || !autoStart) {
            // The user turned it off; never fight that.
            if (!fromWatchdog) {
                record(prefs, action, enabled
                        ? "自动启动开关关着，没启动" : "上次是手动关的，没启动");
            }
            cancelRetry(context);
            cancelWatchdog(context);
            return;
        }
        if (AdBlockVpnService.running
                && AdBlockVpnService.tunnelAlive()) {
            if (!fromWatchdog) {
                record(prefs, action, "正在拦截，不用重启");
            }
            cancelRetry(context);
            scheduleWatchdog(context);
            return;
        }
        // running=true over a dead tunnel (zombie) falls through
        // to the start intent below; the service rebuilds the
        // tunnel instead of trusting the flag. Snapshot the
        // counters first so the restart cannot roll them back.
        if (!hasPermission) {
            if (!fromWatchdog) {
                record(prefs, action, "没拿到连接许可，打开软件按开启");
            }
            cancelRetry(context);
            // Keep checking: permission may come back (the other
            // VPN stopped, or always-on was set in system settings).
            scheduleWatchdog(context);
            return;
        }

        AdBlockVpnService.snapshotCounts(context);
        Intent start = new Intent(context, AdBlockVpnService.class)
                .setAction(AdBlockVpnService.ACTION_START)
                .putExtra(AdBlockVpnService.EXTRA_MODE,
                        prefs.getInt(AdBlockVpnService.KEY_MODE, Blocklist.MODE_FULL));
        boolean sent = true;
        String failReason = "";
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                context.startForegroundService(start);
            } else {
                context.startService(start);
            }
        } catch (Exception e) {
            // Some TVs restrict background starts. The intent stays
            // saved and the watchdog keeps trying; opening the app
            // also resumes protection by itself (see MainActivity).
            sent = false;
            failReason = e.getClass().getSimpleName();
        }
        record(prefs, action, sent
                ? (fromWatchdog
                        ? "发现没在拦截，已自动恢复"
                        : "已发出启动，稍后自检")
                : "系统拦了后台启动（" + failReason + "），稍后继续自检");
        // Quick self-check: did the tunnel actually come up?
        scheduleRetry(context, attempt + 1);
        scheduleWatchdog(context);
    }

    /**
     * Write an 上次自动启动 record from outside the receiver
     * (opening the app restored protection, v3.8), so the next
     * photo of the main screen shows that path too instead of a
     * stale boot record. actionLabel is shown as-is.
     */
    public static void recordEvent(Context context, String actionLabel,
                                   String result) {
        context.getSharedPreferences(
                        AdBlockVpnService.PREFS, Context.MODE_PRIVATE)
                .edit()
                .putLong(AdBlockVpnService.KEY_LAST_AUTO_AT,
                        System.currentTimeMillis())
                .putString(AdBlockVpnService.KEY_LAST_AUTO_ACTION,
                        actionLabel)
                .putString(AdBlockVpnService.KEY_LAST_AUTO_RESULT, result)
                .apply();
    }

    private static void record(SharedPreferences prefs, String action,
                               String result) {
        prefs.edit()
                .putLong(AdBlockVpnService.KEY_LAST_AUTO_AT,
                        System.currentTimeMillis())
                .putString(AdBlockVpnService.KEY_LAST_AUTO_ACTION,
                        friendlyAction(action))
                .putString(AdBlockVpnService.KEY_LAST_AUTO_RESULT, result)
                .apply();
    }

    private static String friendlyAction(String action) {
        if (action == null) return "未知信号";
        if (AutoStartPolicy.isSyncRevivalAction(action)) {
            return "同步复活";
        }
        if (AutoStartPolicy.isRevivalAction(action)) return "开机复活";
        if (AutoStartPolicy.isGuardianAction(action)) return "守卫唤醒";
        if (action.endsWith("BOOT_COMPLETED")
                || action.endsWith("QUICKBOOT_POWERON")) return "开机";
        if (action.endsWith("MY_PACKAGE_REPLACED")) return "软件升级后";
        if (action.endsWith("USER_PRESENT")
                || action.endsWith("DREAMING_STOPPED")
                || action.endsWith("USER_UNLOCKED")) return "电视唤醒";
        if (action.endsWith("ACTION_POWER_CONNECTED")) return "接通电源";
        if (action.endsWith("TIME_SET")) return "开机校时";
        if (action.endsWith("RETRY_AUTOSTART")) return "自检重试";
        if (action.endsWith("WATCHDOG")) return "定时自检";
        return "系统信号";
    }

    /** Schedule the next quick self-check/retry, if attempts remain. */
    public static void scheduleRetry(Context context, int attempt) {
        long delay = AutoStartPolicy.retryDelayMs(attempt);
        if (delay < 0) return;
        scheduleAlarm(context, delay, retryPendingIntent(context, attempt));
    }

    public static void cancelRetry(Context context) {
        // PendingIntent matching ignores extras, so attempt 1 here
        // cancels whichever attempt is currently armed.
        cancelAlarm(context, retryPendingIntent(context, 1));
        // Also cancel the pre-3.7 broadcast retry alarm so an
        // upgrade does not leave a second chain running.
        Intent old = new Intent(context, BootReceiver.class)
                .setAction(ACTION_RETRY);
        cancelAlarm(context, PendingIntent.getBroadcast(
                context, RETRY_REQUEST_CODE, old, pendingFlags()));
    }

    /**
     * (Re)arm the watchdog. Safe to call often: the same
     * PendingIntent replaces the previous alarm. Called from
     * every layer that notices the app is awake (tick arrival,
     * service start, boot broadcast, opening the app, guardian
     * and revival checks) so a single swallowed alarm delivery
     * cannot end the chain. Does nothing when the user has
     * turned protection or auto-start off.
     */
    public static void scheduleWatchdog(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(
                AdBlockVpnService.PREFS, Context.MODE_PRIVATE);
        if (!AutoStartPolicy.watchdogShouldRearm(
                prefs.getBoolean(AdBlockVpnService.KEY_ENABLED, false),
                prefs.getBoolean(AdBlockVpnService.KEY_AUTO_START, true))) {
            return;
        }
        scheduleAlarm(context, AutoStartPolicy.WATCHDOG_INTERVAL_MS,
                watchdogPendingIntent(context));
        WatchdogJobService.schedule(context);
    }

    public static void cancelWatchdog(Context context) {
        cancelAlarm(context, watchdogPendingIntent(context));
        // Also cancel the pre-3.6 broadcast watchdog alarm so an
        // upgrade does not leave two chains running.
        Intent old = new Intent(context, BootReceiver.class)
                .setAction(ACTION_WATCHDOG);
        cancelAlarm(context, PendingIntent.getBroadcast(
                context, WATCHDOG_REQUEST_CODE, old, pendingFlags()));
        WatchdogJobService.cancel(context);
    }

    private static void scheduleAlarm(Context context, long delayMs,
                                      PendingIntent pending) {
        try {
            AlarmManager alarms = (AlarmManager)
                    context.getSystemService(Context.ALARM_SERVICE);
            if (alarms == null) return;
            long triggerAt = SystemClock.elapsedRealtime() + delayMs;
            // An exact alarm also counts as a user-requested action,
            // which lets the receiver start the foreground service
            // from the background on Android 12+. When exact alarms
            // are not allowed, fall back to an inexact idle alarm.
            boolean exact = Build.VERSION.SDK_INT < 31
                    || alarms.canScheduleExactAlarms();
            if (exact && Build.VERSION.SDK_INT >= 23) {
                alarms.setExactAndAllowWhileIdle(
                        AlarmManager.ELAPSED_REALTIME_WAKEUP,
                        triggerAt, pending);
            } else if (Build.VERSION.SDK_INT >= 23) {
                alarms.setAndAllowWhileIdle(
                        AlarmManager.ELAPSED_REALTIME_WAKEUP,
                        triggerAt, pending);
            } else if (Build.VERSION.SDK_INT >= 19) {
                alarms.setWindow(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                        triggerAt, 60 * 1000L, pending);
            } else {
                alarms.set(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                        triggerAt, pending);
            }
        } catch (Exception ignored) {
            // No alarm, no watchdog tick; the backup job and opening
            // the app still resume protection.
        }
    }

    private static void cancelAlarm(Context context, PendingIntent pending) {
        try {
            AlarmManager alarms = (AlarmManager)
                    context.getSystemService(Context.ALARM_SERVICE);
            if (alarms != null) alarms.cancel(pending);
        } catch (Exception ignored) {
        }
    }

    private static PendingIntent retryPendingIntent(Context context,
                                                    int attempt) {
        // v3.7: like the v3.6 watchdog tick, deliver the retry
        // straight to the VPN service as a foreground-service
        // PendingIntent instead of a manifest broadcast, which
        // MIUI TVs gate behind the autostart whitelist. The
        // attempt count rides in the extra; the service reads it
        // and arms the next retry (attempt + 1) exactly as
        // ensureProtection did when the broadcast arrived.
        Intent intent = new Intent(context, AdBlockVpnService.class)
                .setAction(AdBlockVpnService.ACTION_RETRY_TICK)
                .putExtra(EXTRA_ATTEMPT, attempt);
        if (Build.VERSION.SDK_INT >= 26) {
            return PendingIntent.getForegroundService(
                    context, RETRY_REQUEST_CODE, intent,
                    pendingFlags());
        }
        return PendingIntent.getService(
                context, RETRY_REQUEST_CODE, intent, pendingFlags());
    }

    private static PendingIntent watchdogPendingIntent(Context context) {
        // v3.6: deliver the watchdog tick straight to the VPN
        // service as a foreground-service PendingIntent instead of
        // a manifest broadcast. MIUI TVs gate broadcast receivers
        // behind an autostart whitelist that many TVs do not even
        // expose in settings, so the broadcast tick silently never
        // arrived; the exact alarm itself is a foreground-service
        // start exemption on Android 12+.
        Intent intent = new Intent(context, AdBlockVpnService.class)
                .setAction(AdBlockVpnService.ACTION_WATCHDOG_TICK);
        if (Build.VERSION.SDK_INT >= 26) {
            return PendingIntent.getForegroundService(
                    context, WATCHDOG_REQUEST_CODE, intent,
                    pendingFlags());
        }
        return PendingIntent.getService(
                context, WATCHDOG_REQUEST_CODE, intent, pendingFlags());
    }

    private static int pendingFlags() {
        return PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= 23
                        ? PendingIntent.FLAG_IMMUTABLE : 0);
    }
}
