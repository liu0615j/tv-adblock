package com.liu.tvadblock;

import android.accessibilityservice.AccessibilityService;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.SystemClock;
import android.view.accessibility.AccessibilityEvent;

/**
 * System-bound guardian (v3.7).
 *
 * Why this exists: on the Xiaomi TV this was diagnosed on, there is
 * no autostart-management page and no always-on VPN page to set,
 * and the watchdog alarm/job ticks never arrived after standby —
 * protection only came back when the user opened the app, which is
 * exactly the step a normal user will not know to take. An
 * accessibility service is different: once the user enables it
 * once in system settings, the system itself binds it at boot and
 * keeps it alive across standby, with no autostart whitelist
 * involved. So the guardian is awake at the moment the TV wakes,
 * and can bring protection back before the user opens a video.
 *
 * Privacy, by construction: the service config sets
 * canRetrieveWindowContent=false and only listens for
 * window-state-changed events. This code never reads the event's
 * package, class, text or content — an event only means "the TV
 * is awake and something is on screen", which is the cue to check
 * whether protection is down. Nothing about other apps is recorded
 * or persisted.
 *
 * The guardian never fights the user: it only acts when protection
 * was left on and the 开机自动启动 switch is on, through the same
 * BootReceiver.ensureProtection every other layer uses.
 */
public class GuardianService extends AccessibilityService {

    private long lastCheckMs = 0;
    private BroadcastReceiver wakeReceiver;

    @Override
    protected void onServiceConnected() {
        super.onServiceConnected();
        registerWakeReceiver();
        // Boot (or the user just enabled the guardian): check now,
        // without waiting for the first window event.
        checkNow(AutoStartPolicy.GUARDIAN_ACTION_CONNECTED, true);
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        if (event == null) return;
        if (event.getEventType()
                != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            return;
        }
        // Deliberately nothing is read from the event beyond its
        // type: no package name, no class name, no text.
        checkNow(AutoStartPolicy.GUARDIAN_ACTION_EVENT, false);
    }

    @Override
    public void onInterrupt() {
        // Nothing to interrupt: the guardian gives no feedback.
    }

    @Override
    public boolean onUnbind(Intent intent) {
        unregisterWakeReceiver();
        return super.onUnbind(intent);
    }

    @Override
    public void onDestroy() {
        unregisterWakeReceiver();
        super.onDestroy();
    }

    /**
     * While the guardian process is alive, SCREEN_ON / USER_PRESENT
     * can be received dynamically (manifest receivers cannot get
     * SCREEN_ON at all), so a standby wake is noticed immediately
     * instead of at the next window change.
     */
    private void registerWakeReceiver() {
        if (wakeReceiver != null) return;
        wakeReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                checkNow(AutoStartPolicy.GUARDIAN_ACTION_WAKE, true);
            }
        };
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_SCREEN_ON);
        filter.addAction(Intent.ACTION_USER_PRESENT);
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(wakeReceiver, filter,
                        Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(wakeReceiver, filter);
            }
        } catch (Exception e) {
            // Window events still cover wake; never crash the
            // guardian over the extra receiver.
            wakeReceiver = null;
        }
    }

    private void unregisterWakeReceiver() {
        if (wakeReceiver == null) return;
        try {
            unregisterReceiver(wakeReceiver);
        } catch (Exception ignored) {
        }
        wakeReceiver = null;
    }

    /**
     * One guardian check. force (connected / screen-on) bypasses
     * the event throttle but still only acts when protection is
     * down and the user left it on.
     */
    private synchronized void checkNow(String action, boolean force) {
        SharedPreferences prefs = getSharedPreferences(
                AdBlockVpnService.PREFS, MODE_PRIVATE);
        boolean wantOn = prefs.getBoolean(
                AdBlockVpnService.KEY_ENABLED, false)
                && prefs.getBoolean(
                        AdBlockVpnService.KEY_AUTO_START, true);
        if (!wantOn) {
            // Manually stopped or auto-start switched off: stay
            // silent, record nothing, never turn it back on.
            return;
        }
        boolean alive = AdBlockVpnService.running
                && AdBlockVpnService.tunnelAlive();
        long now = SystemClock.elapsedRealtime();
        if (!force && !AutoStartPolicy.guardianShouldCheck(
                now, lastCheckMs, alive)) {
            return;
        }
        lastCheckMs = now;
        // A guardian check reaching the app is a self-check that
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
