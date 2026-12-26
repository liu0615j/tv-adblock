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
 * Restarts protection when the TV comes up or wakes up, if the user
 * left it on, the 开机自动启动 switch is on (default) and VPN
 * permission was already granted. Never prompts on its own.
 *
 * TVs differ: a cold boot sends BOOT_COMPLETED, some send a vendor
 * QUICKBOOT_POWERON on fast start, a long standby wake may send only
 * USER_PRESENT / POWER_CONNECTED, and an app upgrade sends
 * MY_PACKAGE_REPLACED. All of them land here.
 *
 * A start attempt is not proof the tunnel came up (the system may
 * still be booting, or may refuse the background start), so every
 * attempt schedules a self-check alarm: if protection is still down
 * at the check, try again, with backoff, a bounded number of times.
 * The last attempt and its result are recorded so the main screen
 * can show what actually happened instead of guessing.
 */
public class BootReceiver extends BroadcastReceiver {

    public static final String ACTION_RETRY =
            "com.liu.tvadblock.RETRY_AUTOSTART";
    public static final String EXTRA_ATTEMPT = "attempt";
    private static final int RETRY_REQUEST_CODE = 7311;

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        boolean isRetry = ACTION_RETRY.equals(action);
        if (!isRetry && !AutoStartPolicy.isBootAction(action)) return;
        int attempt = isRetry
                ? intent.getIntExtra(EXTRA_ATTEMPT, 1) : 0;

        SharedPreferences prefs = context.getSharedPreferences(
                AdBlockVpnService.PREFS, Context.MODE_PRIVATE);
        boolean enabled = prefs.getBoolean(AdBlockVpnService.KEY_ENABLED, false);
        boolean autoStart = prefs.getBoolean(AdBlockVpnService.KEY_AUTO_START, true);
        boolean hasPermission = VpnService.prepare(context) == null;

        if (AdBlockVpnService.running) {
            record(prefs, action, "正在拦截，不用重启");
            cancelRetry(context);
            return;
        }
        if (!enabled || !autoStart) {
            // The user turned it off; never fight that.
            record(prefs, action, enabled
                    ? "自动启动开关关着，没启动" : "上次是手动关的，没启动");
            cancelRetry(context);
            return;
        }
        if (!hasPermission) {
            record(prefs, action, "没拿到连接许可，打开软件按开启");
            cancelRetry(context);
            return;
        }

        Intent start = new Intent(context, AdBlockVpnService.class)
                .setAction(AdBlockVpnService.ACTION_START)
                .putExtra(AdBlockVpnService.EXTRA_MODE,
                        prefs.getInt(AdBlockVpnService.KEY_MODE, Blocklist.MODE_FULL));
        boolean sent = true;
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                context.startForegroundService(start);
            } else {
                context.startService(start);
            }
        } catch (Exception e) {
            // Some TVs restrict background starts. The intent stays
            // saved, the self-check below retries, and opening the
            // app resumes protection by itself (see MainActivity).
            sent = false;
        }
        record(prefs, action, sent
                ? "已发出启动，稍后自检"
                : "系统拦了后台启动，稍后自检重试");
        // Self-check: did the tunnel actually come up?
        scheduleRetry(context, attempt + 1);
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
        if (action.endsWith("BOOT_COMPLETED")
                || action.endsWith("QUICKBOOT_POWERON")) return "开机";
        if (action.endsWith("MY_PACKAGE_REPLACED")) return "软件升级后";
        if (action.endsWith("USER_PRESENT")
                || action.endsWith("DREAMING_STOPPED")
                || action.endsWith("USER_UNLOCKED")) return "电视唤醒";
        if (action.endsWith("ACTION_POWER_CONNECTED")) return "接通电源";
        if (action.endsWith("TIME_SET")) return "开机校时";
        if (action.endsWith("RETRY_AUTOSTART")) return "自检重试";
        return "系统信号";
    }

    /** Schedule the next self-check/retry, if attempts remain. */
    public static void scheduleRetry(Context context, int attempt) {
        long delay = AutoStartPolicy.retryDelayMs(attempt);
        if (delay < 0) return;
        try {
            AlarmManager alarms = (AlarmManager)
                    context.getSystemService(Context.ALARM_SERVICE);
            if (alarms == null) return;
            long triggerAt = SystemClock.elapsedRealtime() + delay;
            PendingIntent pending = retryPendingIntent(context, attempt);
            if (Build.VERSION.SDK_INT >= 23) {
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
            // No alarm, no retry; opening the app still resumes.
        }
    }

    public static void cancelRetry(Context context) {
        try {
            AlarmManager alarms = (AlarmManager)
                    context.getSystemService(Context.ALARM_SERVICE);
            if (alarms != null) {
                alarms.cancel(retryPendingIntent(context, 1));
            }
        } catch (Exception ignored) {
        }
    }

    private static PendingIntent retryPendingIntent(Context context,
                                                    int attempt) {
        Intent intent = new Intent(context, BootReceiver.class)
                .setAction(ACTION_RETRY)
                .putExtra(EXTRA_ATTEMPT, attempt);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= 23
                        ? PendingIntent.FLAG_IMMUTABLE : 0);
        return PendingIntent.getBroadcast(
                context, RETRY_REQUEST_CODE, intent, flags);
    }
}
