package com.liu.tvadblock;

import android.content.ComponentName;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.SystemClock;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

/**
 * System-bound revival listener (v3.8) — the main fix for
 * "standby wake, open a video, see an ad; open this app once, ad
 * gone" on Xiaomi TVs.
 *
 * Root cause: the TV's standby firmware force-stops
 * non-whitelisted third-party apps. That one force-stop cancels
 * the watchdog alarm and jobs, stops broadcast delivery, and
 * switches the accessibility guardian off, so every earlier
 * layer (v3.4-v3.7) died the same way and only opening the app
 * brought protection back. Notification access is different:
 * the grant survives a force-stop and the system rebinds this
 * listener by itself after boot/standby-wake, with no autostart
 * whitelist involved. So onListenerConnected is a wake-up call
 * the firmware cannot take away, and protection is restored
 * before the user opens a video.
 *
 * Privacy, by construction: this service never reads
 * notification content. onNotificationPosted does not touch the
 * StatusBarNotification at all — not its package, title, text or
 * extras; a posted notification only means "the TV is awake",
 * used as a throttled cue to check whether protection is down.
 * Nothing about other apps is recorded or persisted.
 *
 * The listener never fights the user: it only acts when
 * protection was left on and the 开机自动启动 switch is on,
 * through the same BootReceiver.ensureProtection every other
 * layer uses. A manual stop or switching auto-start off means
 * it stays silent.
 */
public class RevivalListenerService extends NotificationListenerService {

    /**
     * Whether the system currently has this listener bound.
     * MainActivity uses it to request a rebind when the user has
     * granted notification access but the system has not bound
     * the listener (seen on some TVs after an upgrade).
     */
    public static volatile boolean connected = false;

    private long lastCheckMs = 0;

    @Override
    public void onListenerConnected() {
        super.onListenerConnected();
        connected = true;
        // Boot/standby-wake rebind (or the user just enabled
        // 开机复活): check now, without waiting for a
        // notification or a window event.
        checkNow(AutoStartPolicy.REVIVAL_ACTION_CONNECTED, true);
    }

    @Override
    public void onListenerDisconnected() {
        connected = false;
        super.onListenerDisconnected();
        // Ask the system to bind us again. If the user revoked
        // notification access this simply does nothing (and may
        // throw, hence the guard); if the system dropped the
        // binding on its own, this is how it comes back without
        // the user touching settings again.
        if (Build.VERSION.SDK_INT >= 24) {
            try {
                requestRebind(new ComponentName(
                        this, RevivalListenerService.class));
            } catch (Exception ignored) {
            }
        }
    }

    @Override
    public void onNotificationPosted(StatusBarNotification sbn) {
        // Deliberately nothing is read from sbn: no package, no
        // title, no text. The callback itself is the cue.
        checkNow(AutoStartPolicy.REVIVAL_ACTION_NOTIFICATION, false);
    }

    @Override
    public void onNotificationRemoved(StatusBarNotification sbn) {
        // Same as posted: content is never read. Removal is not
        // used as a cue; connected + posted cover wake-up.
    }

    /**
     * One revival check. force (listener connected) bypasses the
     * notification throttle but still only acts when protection
     * is down (or a zombie over a dead tunnel) and the user left
     * it on.
     */
    private synchronized void checkNow(String action, boolean force) {
        SharedPreferences prefs = getSharedPreferences(
                AdBlockVpnService.PREFS, MODE_PRIVATE);
        boolean enabled = prefs.getBoolean(
                AdBlockVpnService.KEY_ENABLED, false);
        boolean autoStart = prefs.getBoolean(
                AdBlockVpnService.KEY_AUTO_START, true);
        if (!AutoStartPolicy.watchdogShouldRearm(enabled, autoStart)) {
            // Manually stopped or auto-start switched off: stay
            // silent, record nothing, never turn it back on.
            return;
        }
        boolean alive = AdBlockVpnService.running
                && AdBlockVpnService.tunnelAlive();
        long now = SystemClock.elapsedRealtime();
        if (!force && !AutoStartPolicy.revivalShouldCheck(
                now, lastCheckMs, alive)) {
            return;
        }
        lastCheckMs = now;
        // A revival check reaching the app is a self-check that
        // arrived; show it in 上次自检 like the alarm/job ticks.
        prefs.edit().putLong(AdBlockVpnService.KEY_LAST_TICK_AT,
                System.currentTimeMillis()).apply();
        if (alive) {
            // Already intercepting; just keep the alarm watchdog
            // armed and leave the 上次自动启动 record alone.
            BootReceiver.scheduleWatchdog(this);
            return;
        }
        BootReceiver.ensureProtection(this, action, 0, false);
    }
}
