package com.liu.tvadblock;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;

/**
 * Restarts protection when the TV comes up, if the user left it on,
 * the 开机自动启动 switch is on (default) and VPN permission was
 * already granted. Never prompts on its own.
 *
 * TVs differ: a cold boot sends BOOT_COMPLETED, some send a vendor
 * QUICKBOOT_POWERON on fast start, and an app upgrade sends
 * MY_PACKAGE_REPLACED (installing an update kills the VPN, so this
 * brings it straight back). All of them land here.
 */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !AutoStartPolicy.isBootAction(intent.getAction())) {
            return;
        }
        SharedPreferences prefs = context.getSharedPreferences(
                AdBlockVpnService.PREFS, Context.MODE_PRIVATE);
        boolean enabled = prefs.getBoolean(AdBlockVpnService.KEY_ENABLED, false);
        boolean autoStart = prefs.getBoolean(AdBlockVpnService.KEY_AUTO_START, true);
        boolean hasPermission = VpnService.prepare(context) == null;
        if (!AutoStartPolicy.shouldAutoStart(
                enabled, autoStart, hasPermission, AdBlockVpnService.running)) {
            return;
        }
        Intent start = new Intent(context, AdBlockVpnService.class)
                .setAction(AdBlockVpnService.ACTION_START)
                .putExtra(AdBlockVpnService.EXTRA_MODE,
                        prefs.getInt(AdBlockVpnService.KEY_MODE, Blocklist.MODE_FULL));
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                context.startForegroundService(start);
            } else {
                context.startService(start);
            }
        } catch (Exception ignored) {
            // Some TVs restrict background starts. The intent stays
            // saved, so opening the app resumes protection by itself
            // (see MainActivity), and the next boot tries again.
        }
    }
}
