package com.liu.tvadblock;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.os.PowerManager;
import android.provider.Settings;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.util.List;

/**
 * Remote-friendly two pages (v3.11): 主页 holds only the
 * switches, 设置 holds setup, learning buttons, counters and
 * the most recent blocked / queried domains so a photo of
 * that page shows which app the ads came from. Consequential
 * presses （关闭 / 换弱模式 / 关自动启动 / 清空学习） need a
 * second press within 5 seconds （防误按）.
 */
public class MainActivity extends Activity {

    private static final int REQ_VPN = 1001;

    private View mainLayout;
    private View settingsLayout;
    private boolean inSettings;
    private TextView statusView;
    private TextView mainStatsView;
    private TextView statsView;
    private TextView blockedListView;
    private TextView queryListView;
    private Button toggleButton;
    private Button modeButton;
    private Button autoButton;
    private Button settingsButton;
    private Button backButton;
    private TextView autoStatusView;
    private Button keepAliveButton;
    private Button learnButton;
    private Button rescueButton;
    private Button clearButton;
    private TextView learnedView;
    // 防误按 (v3.11): consequential actions need a second press
    // within ARM_MS. First press only arms the button and says
    // so; doing nothing (or pressing anything else / 返回)
    // cancels, leaving protection exactly as it was.
    private static final long ARM_MS = 5000;
    private long armToggleUntil;
    private long armModeUntil;
    private long armAutoUntil;
    private long armClearUntil;

    private boolean armed(long until) {
        return System.currentTimeMillis() < until;
    }

    private void disarmAll() {
        armToggleUntil = 0;
        armModeUntil = 0;
        armAutoUntil = 0;
        armClearUntil = 0;
    }

    private boolean anyArmed() {
        return armed(armToggleUntil) || armed(armModeUntil)
                || armed(armAutoUntil) || armed(armClearUntil);
    }
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable refresher = new Runnable() {
        @Override public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        SharedPreferences prefs0 = getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE);
        if (!prefs0.contains(AdBlockVpnService.KEY_FULL_DEFAULTED)) {
            // v3.0 first run: default to 全拦强力 once; the mode
            // button switches back to the old modes any time.
            prefs0.edit().putBoolean(AdBlockVpnService.KEY_FULL_DEFAULTED, true)
                    .putBoolean(AdBlockVpnService.KEY_SMART_DEFAULTED, true)
                    .putInt(AdBlockVpnService.KEY_MODE, Blocklist.MODE_FULL).apply();
        }
        AdBlockVpnService.loadLearned(this);
        mainLayout = buildMainLayout();
        settingsLayout = buildSettingsLayout();
        setContentView(mainLayout);
        // 防误按: when protection is on (the normal case) the
        // remote starts on 设置, so a stray OK press opens
        // settings instead of closing protection. Only when it
        // is off does focus start on 开启去广告.
        boolean enabled = prefs0.getBoolean(
                AdBlockVpnService.KEY_ENABLED, false);
        (enabled ? settingsButton : toggleButton).requestFocus();
    }

    private void showSettings() {
        disarmAll();
        inSettings = true;
        setContentView(settingsLayout);
        backButton.post(new Runnable() {
            @Override public void run() { backButton.requestFocus(); }
        });
        refresh();
    }

    private void showMain() {
        disarmAll();
        inSettings = false;
        setContentView(mainLayout);
        settingsButton.post(new Runnable() {
            @Override public void run() { settingsButton.requestFocus(); }
        });
        refresh();
    }

    @Override
    public void onBackPressed() {
        if (anyArmed()) {
            // 返回 first cancels a pending 防误按 confirmation.
            disarmAll();
            Toast.makeText(this, "已取消，没有改动",
                    Toast.LENGTH_SHORT).show();
            refresh();
            return;
        }
        if (inSettings) {
            showMain();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onResume() {
        super.onResume();
        maybeAutoResume();
        refresh();
        handler.postDelayed(refresher, 1000);
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(refresher);
        super.onPause();
    }

    private void maybeAutoResume() {
        SharedPreferences prefs =
                getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE);
        boolean enabled = prefs.getBoolean(AdBlockVpnService.KEY_ENABLED, false);
        boolean auto = prefs.getBoolean(AdBlockVpnService.KEY_AUTO_START, true);
        boolean hasPermission = VpnService.prepare(this) == null;
        if (enabled && auto) {
            // (Re)arm the watchdog whenever the user opens the
            // app, so upgrading once is enough for it to keep
            // protection up by itself from then on.
            BootReceiver.scheduleWatchdog(this);
            // Arm the sync revival (v3.9) the same way: opening
            // the app once after upgrading is the whole setup,
            // no settings page to find on TVs that hide it.
            RevivalSync.ensure(this);
            // Granted 开机复活 but the system has not bound the
            // listener (seen after upgrades on some TVs): ask
            // for a rebind so the next standby wake still works.
            if (revivalEnabled() && !RevivalListenerService.connected
                    && android.os.Build.VERSION.SDK_INT >= 24) {
                try {
                    android.service.notification
                            .NotificationListenerService.requestRebind(
                                    new android.content.ComponentName(
                                            this,
                                            RevivalListenerService.class));
                } catch (Exception ignored) {
                }
            }
        }
        boolean alive = AdBlockVpnService.running
                && AdBlockVpnService.tunnelAlive();
        if (AutoStartPolicy.shouldAutoStart(
                enabled, auto, hasPermission, alive)) {
            // Opening the app restored protection (v3.8): leave
            // the same 上次自动启动 record + counter snapshot
            // the automatic layers leave, so a photo of this
            // screen shows this path instead of a stale record.
            AdBlockVpnService.snapshotCounts(this);
            BootReceiver.recordEvent(this, "打开软件",
                    "发现没在拦截，已自动恢复");
            startVpnService();
        }
    }

    private boolean autoStartOn() {
        return getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE)
                .getBoolean(AdBlockVpnService.KEY_AUTO_START, true);
    }

    private void onSwitchAutoStart() {
        // 防误按: turning auto-start OFF needs a second press;
        // turning it back on is one press.
        if (autoStartOn() && !armed(armAutoUntil)) {
            disarmAll();
            armAutoUntil = System.currentTimeMillis() + ARM_MS;
            Toast.makeText(this,
                    "防误按：再按一次才关开机自动启动，不按就保持开着",
                    Toast.LENGTH_LONG).show();
            refresh();
            return;
        }
        disarmAll();
        boolean next = !autoStartOn();
        getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE)
                .edit().putBoolean(AdBlockVpnService.KEY_AUTO_START, next).commit();
        Toast.makeText(this, next
                        ? "开机自动启动已开：关机再开，它自己开始拦截"
                        : "开机自动启动已关：每次要自己按开启",
                Toast.LENGTH_LONG).show();
        if (next) {
            maybeAutoResume();
        } else {
            BootReceiver.cancelRetry(this);
            BootReceiver.cancelWatchdog(this);
        }
        refresh();
    }

    /**
     * One-time setup for TVs that aggressively clean background
     * apps. The watchdog handles the common case by itself; these
     * system switches are the extra lock for stubborn TVs.
     */
    private void onKeepAliveSettings() {
        String[] items = {
                "① 同步复活（已自动备好，点这里看）",
                "② 开启通知复活（有开关页的电视）",
                "③ 开启守卫（辅助，也开一下）",
                "④ 允许自启动",
                "⑤ 设为系统常开",
                "⑥ 允许后台运行（电池优化）",
                "⑦ 打开应用设置（找自启动）"
        };
        new AlertDialog.Builder(this)
                .setTitle("开机自己启动：按顺序设置一次")
                .setItems(items, new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        if (which == 0) showSyncRevivalStatus();
                        else if (which == 1) openRevivalSettings();
                        else if (which == 2) openGuardianSettings();
                        else if (which == 3) openAutoStartSettings();
                        else if (which == 4) openVpnSettings();
                        else if (which == 5) openBatterySettings();
                        else openAppSettings();
                    }
                })
                .show();
    }

    /**
     * 同步复活 (v3.9) needs no setup at all: opening the app
     * arms it. This entry only reports whether it is armed, so
     * the user is never sent hunting for a settings page the
     * TV firmware hides (Xiaomi hides the notification-access
     * page, which is why v3.8's ① appeared to do nothing).
     */
    private void showSyncRevivalStatus() {
        boolean ready = RevivalSync.ensure(this);
        Toast.makeText(this, ready
                        ? "同步复活已备好：电视待机清理后，它会自己"
                                + "恢复拦截，不用再开任何开关"
                        : "同步复活还没备好：先确认去广告开着、"
                                + "开机自动启动开着，再打开一次软件",
                Toast.LENGTH_LONG).show();
        refresh();
    }

    /**
     * 通知复活 (v3.8) is an extra layer where the TV exposes
     * the page: enable
     * 「电视去广告开机复活」 once in the system's notification
     * access settings. Notification access survives the standby
     * force-stop that kills every other layer, and the system
     * rebinds the listener itself at boot/wake to restore
     * protection. It never reads notification content.
     */
    private void openRevivalSettings() {
        if (revivalEnabled()) {
            Toast.makeText(this,
                    "开机复活已经开着了，电视开机它会自己恢复拦截",
                    Toast.LENGTH_LONG).show();
            return;
        }
        Toast.makeText(this,
                "找到「电视去广告开机复活」，打开它。它不读通知内容，"
                        + "只负责开机恢复拦截",
                Toast.LENGTH_LONG).show();
        if (tryStart(new Intent(
                Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))) {
            return;
        }
        // Some TVs drop the generic action; try the settings
        // apps' own notification-access pages by component name.
        String[][] pages = {
            {"com.android.settings",
             "com.android.settings.Settings$NotificationAccessSettingsActivity"},
            {"com.android.settings",
             "com.android.settings.notification.NotificationAccessSettingsActivity"},
            {"com.android.tv.settings",
             "com.android.tv.settings.notification.NotificationAccessSettingsActivity"},
        };
        for (String[] page : pages) {
            Intent intent = new Intent()
                    .setComponent(new android.content.ComponentName(
                            page[0], page[1]))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            if (tryStart(intent)) return;
        }
        Toast.makeText(this,
                "这台电视没打开开机复活设置页。可以在电视设置里找"
                        + "「通知使用权」，打开「电视去广告开机复活」；"
                        + "找不到就拍照片发回来",
                Toast.LENGTH_LONG).show();
    }

    /** Whether our revival listener is enabled in system
     *  settings. Only our own service is ever looked for. */
    private boolean revivalEnabled() {
        try {
            String enabled = Settings.Secure.getString(
                    getContentResolver(),
                    "enabled_notification_listeners");
            return AutoStartPolicy.isRevivalListed(
                    enabled, getPackageName(),
                    RevivalListenerService.class.getName());
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * The guardian (v3.7) is the one setup that works on TVs with
     * no autostart page and no always-on VPN page: enable
     * 「电视去广告守卫」 once in the system's accessibility
     * settings and the system itself wakes it at boot/standby-wake
     * to restore protection. It never reads screen content.
     */
    private void openGuardianSettings() {
        if (guardianEnabled()) {
            Toast.makeText(this,
                    "守卫已经开着了，电视开机它会自己恢复拦截",
                    Toast.LENGTH_LONG).show();
            return;
        }
        Toast.makeText(this,
                "找到「电视去广告守卫」，打开它。它不读屏幕内容，"
                        + "只负责开机恢复拦截",
                Toast.LENGTH_LONG).show();
        if (tryStart(new Intent(
                Settings.ACTION_ACCESSIBILITY_SETTINGS))) {
            return;
        }
        // Some TVs drop the generic action; try the settings apps'
        // own accessibility pages by component name.
        String[][] pages = {
            {"com.android.settings",
             "com.android.settings.Settings$AccessibilitySettingsActivity"},
            {"com.android.settings",
             "com.android.settings.accessibility.AccessibilitySettingsActivity"},
            {"com.android.tv.settings",
             "com.android.tv.settings.accessibility.AccessibilitySettingsActivity"},
        };
        for (String[] page : pages) {
            Intent intent = new Intent()
                    .setComponent(new android.content.ComponentName(
                            page[0], page[1]))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            if (tryStart(intent)) return;
        }
        Toast.makeText(this,
                "这台电视没打开守卫设置页。可以在电视设置里找"
                        + "「无障碍」，打开「电视去广告守卫」",
                Toast.LENGTH_LONG).show();
    }

    /** Whether our guardian service is enabled in system settings.
     *  Only our own service is ever looked for. */
    private boolean guardianEnabled() {
        try {
            android.view.accessibility.AccessibilityManager am =
                    (android.view.accessibility.AccessibilityManager)
                            getSystemService(ACCESSIBILITY_SERVICE);
            if (am != null) {
                for (AccessibilityServiceInfo info
                        : am.getEnabledAccessibilityServiceList(
                                AccessibilityServiceInfo
                                        .FEEDBACK_ALL_MASK)) {
                    if (info.getResolveInfo() != null
                            && info.getResolveInfo().serviceInfo != null
                            && getPackageName().equals(
                                    info.getResolveInfo()
                                            .serviceInfo.packageName)
                            && GuardianService.class.getName().equals(
                                    info.getResolveInfo()
                                            .serviceInfo.name)) {
                        return true;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        try {
            String enabled = Settings.Secure.getString(
                    getContentResolver(),
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            return AutoStartPolicy.isGuardianListed(
                    enabled, getPackageName(),
                    GuardianService.class.getName());
        } catch (Exception e) {
            return false;
        }
    }

    private void openBatterySettings() {
        if (android.os.Build.VERSION.SDK_INT >= 23) {
            PowerManager pm = (PowerManager)
                    getSystemService(Context.POWER_SERVICE);
            if (pm != null && pm.isIgnoringBatteryOptimizations(
                    getPackageName())) {
                Toast.makeText(this, "已经允许后台运行了，不用再设置",
                        Toast.LENGTH_LONG).show();
                return;
            }
            Intent intent = new Intent(
                    Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
                    .setData(Uri.parse("package:" + getPackageName()));
            if (tryStart(intent)) return;
            if (tryStart(new Intent(
                    Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))) {
                return;
            }
        }
        openAppSettings();
    }

    /** Vendor autostart-management pages (v3.6). MIUI gates
     *  broadcast receivers behind this whitelist and many TVs do
     *  not expose it in the settings UI at all, so jump straight
     *  to the page by component name and fall through the list. */
    private void openAutoStartSettings() {
        Toast.makeText(this,
                "找到「电视去广告」，把允许自启动打开",
                Toast.LENGTH_LONG).show();
        String[][] pages = {
            {"com.miui.securitycenter",
             "com.miui.permcenter.autostart.AutoStartManagementActivity"},
            {"com.miui.securitycenter",
             "com.miui.permcenter.permissions.PermissionsEditorActivity"},
            {"com.coloros.safecenter",
             "com.coloros.safecenter.permission.startup.StartupAppListActivity"},
            {"com.oppo.safe",
             "com.oppo.safe.permission.startup.StartupAppListActivity"},
            {"com.vivo.permissionmanager",
             "com.vivo.permissionmanager.activity.BgStartUpManagerActivity"},
            {"com.huawei.systemmanager",
             "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"},
        };
        for (String[] page : pages) {
            Intent intent = new Intent()
                    .setComponent(new android.content.ComponentName(
                            page[0], page[1]))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            if (tryStart(intent)) return;
        }
        Toast.makeText(this,
                "这台电视没有自启动管理页，软件会自己定时恢复",
                Toast.LENGTH_LONG).show();
    }

    private void openVpnSettings() {
        Toast.makeText(this,
                "选「电视去广告」，打开常开；「阻止没有 VPN 的连接」不要开",
                Toast.LENGTH_LONG).show();
        if (tryStart(new Intent(Settings.ACTION_VPN_SETTINGS))) return;
        // Some TVs drop the generic action; try the settings app's
        // own VPN pages by component name before giving up.
        String[][] pages = {
            {"com.android.settings",
             "com.android.settings.Settings$VpnSettingsActivity"},
            {"com.android.settings",
             "com.android.settings.vpn2.VpnSettings"},
            {"com.android.tv.settings",
             "com.android.tv.settings.connectivity.NetworkActivity"},
        };
        for (String[] page : pages) {
            Intent intent = new Intent()
                    .setComponent(new android.content.ComponentName(
                            page[0], page[1]))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            if (tryStart(intent)) return;
        }
        Toast.makeText(this,
                "这台电视没有系统常开页，软件会自己定时恢复",
                Toast.LENGTH_LONG).show();
    }

    private void openAppSettings() {
        Toast.makeText(this,
                "在里面找「自启动」或「后台运行」，给电视去广告打开",
                Toast.LENGTH_LONG).show();
        tryStart(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                .setData(Uri.parse("package:" + getPackageName())));
    }

    private boolean tryStart(Intent intent) {
        try {
            startActivity(intent);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private int savedMode() {
        return Blocklist.normalizeMode(
                getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE)
                        .getInt(AdBlockVpnService.KEY_MODE,
                                Blocklist.MODE_FULL));
    }

    /**
     * 主页 (v3.11): only the switches. Everything else lives in
     * 设置, so opening the app shows one short list and a stray
     * remote press has little to hit.
     */
    private View buildMainLayout() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.HORIZONTAL);
        root.setBackgroundColor(Color.WHITE);
        root.setPadding(dp(36), dp(14), dp(36), dp(14));
        root.addView(new View(this), new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 0.5f));

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        root.addView(content, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 2f));
        root.addView(new View(this), new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 0.5f));

        content.addView(text("电视去广告 强力版", 34, true, Color.BLACK));
        content.addView(text("版本 v3.11", 20, true,
                Color.rgb(0x15, 0x65, 0xC0)));

        statusView = text("", 27, true, Color.BLACK);
        statusView.setPadding(0, dp(10), 0, dp(2));
        content.addView(statusView);

        mainStatsView = text("", 20, false, Color.DKGRAY);
        mainStatsView.setPadding(0, 0, 0, dp(12));
        content.addView(mainStatsView);

        toggleButton = bigButton("");
        toggleButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onToggle(); }
        });
        content.addView(toggleButton);

        modeButton = bigButton("");
        modeButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onSwitchMode(); }
        });
        content.addView(modeButton, belowParams());

        autoButton = bigButton("");
        autoButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onSwitchAutoStart(); }
        });
        content.addView(autoButton, belowParams());

        settingsButton = bigButton("设置");
        settingsButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showSettings(); }
        });
        content.addView(settingsButton, belowParams());

        TextView hint = text(
                "防误按：关闭去广告、换成智能拦截、关开机自动启动，"
                        + "都要按两次才生效；不按就保持原样。",
                15, false, Color.GRAY);
        hint.setPadding(0, dp(12), 0, 0);
        content.addView(hint);

        return root;
    }

    /**
     * 设置 (v3.11): setup, learning buttons and the diagnostic
     * lists moved off the main page. 返回主页 (or the remote's
     * back key) goes back without changing anything.
     */
    private View buildSettingsLayout() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.HORIZONTAL);
        root.setBackgroundColor(Color.WHITE);
        root.setPadding(dp(36), dp(14), dp(36), dp(14));

        LinearLayout left = new LinearLayout(this);
        left.setOrientation(LinearLayout.VERTICAL);
        root.addView(left, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 1.1f));

        left.addView(text("设置", 32, true, Color.BLACK));

        backButton = bigButton("返回主页");
        backButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showMain(); }
        });
        left.addView(backButton, belowParams());

        keepAliveButton = bigButton("开机自己启动设置（只需设置一次）");
        keepAliveButton.setTextSize(21);
        keepAliveButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                disarmAll();
                onKeepAliveSettings();
            }
        });
        left.addView(keepAliveButton, belowParams());

        learnButton = bigButton("刚才有广告");
        learnButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onLearn(); }
        });
        left.addView(learnButton, belowParams());

        rescueButton = bigButton("视频打不开");
        rescueButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onRescue(); }
        });
        left.addView(rescueButton, belowParams());

        clearButton = bigButton("清空学习记录");
        clearButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onClearLearned(); }
        });
        left.addView(clearButton, belowParams());

        learnedView = text("", 15, false, Color.DKGRAY);
        learnedView.setPadding(0, dp(8), dp(24), 0);
        left.addView(learnedView);

        LinearLayout right = new LinearLayout(this);
        right.setOrientation(LinearLayout.VERTICAL);
        right.setPadding(dp(28), 0, 0, 0);
        root.addView(right, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 1f));

        autoStatusView = text("", 15, false, Color.DKGRAY);
        right.addView(autoStatusView);

        statsView = text("", 21, true, Color.BLACK);
        statsView.setPadding(0, dp(8), 0, 0);
        right.addView(statsView);

        right.addView(sectionTitle("最近拦下的广告地址："));
        blockedListView = monoText();
        right.addView(blockedListView);

        right.addView(sectionTitle("最近查询的地址（拍照发回来能看出是哪个 App）："));
        queryListView = monoText();
        right.addView(queryListView);

        TextView note = text(
                "说明：和正片拼在同一条流里的插播靠拦连接也拦不住，"
                        + "这不是没开对。关掉开关后电视恢复正常上网。",
                15, false, Color.GRAY);
        note.setPadding(0, dp(12), 0, 0);
        right.addView(note);

        return root;
    }

    private LinearLayout.LayoutParams belowParams() {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(54));
        params.topMargin = dp(10);
        return params;
    }

    private TextView text(String s, int sp, boolean bold, int color) {
        TextView tv = new TextView(this);
        tv.setText(s);
        tv.setTextSize(sp);
        tv.setTextColor(color);
        if (bold) tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setLineSpacing(0, 1.15f);
        return tv;
    }

    private TextView sectionTitle(String s) {
        TextView tv = text(s, 17, true, Color.BLACK);
        tv.setPadding(0, dp(10), 0, dp(3));
        return tv;
    }

    private TextView monoText() {
        TextView tv = new TextView(this);
        tv.setTextSize(15);
        tv.setTextColor(Color.rgb(0x33, 0x33, 0x33));
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setLineSpacing(0, 1.2f);
        return tv;
    }

    private Button bigButton(String s) {
        Button b = new Button(this);
        b.setText(s);
        b.setTextSize(24);
        b.setAllCaps(false);
        b.setFocusable(true);
        b.setGravity(Gravity.CENTER);
        b.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(54)));
        return b;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------
    private void onToggle() {
        // 防误按: closing protection needs a second press;
        // opening it is one press.
        if (AdBlockVpnService.running && !armed(armToggleUntil)) {
            disarmAll();
            armToggleUntil = System.currentTimeMillis() + ARM_MS;
            Toast.makeText(this,
                    "防误按：再按一次才关闭去广告，不按就保持拦截",
                    Toast.LENGTH_LONG).show();
            refresh();
            return;
        }
        disarmAll();
        if (AdBlockVpnService.running) {
            SharedPreferences prefs = getSharedPreferences(
                    AdBlockVpnService.PREFS, MODE_PRIVATE);
            boolean alwaysOn = prefs.getBoolean(
                    AdBlockVpnService.KEY_ALWAYS_ON, false);
            prefs.edit().putBoolean(AdBlockVpnService.KEY_ENABLED, false).commit();
            BootReceiver.cancelRetry(this);
            BootReceiver.cancelWatchdog(this);
            Intent stop = new Intent(this, AdBlockVpnService.class)
                    .setAction(AdBlockVpnService.ACTION_STOP);
            startService(stop);
            Toast.makeText(this, alwaysOn
                            ? "已关闭；设了系统常开的话电视还会自己打开，"
                                    + "要到防清理设置里关掉常开"
                            : "已关闭，电视恢复正常上网",
                    Toast.LENGTH_LONG).show();
            handler.postDelayed(new Runnable() { @Override public void run() { refresh(); } }, 400);
            return;
        }
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, REQ_VPN);
        } else {
            startVpnService();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                startVpnService();
            } else {
                Toast.makeText(this, "没有允许连接，去广告没开起来。再按一次开启，选允许",
                        Toast.LENGTH_LONG).show();
                refresh();
            }
        }
    }

    private void startVpnService() {
        getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE)
                .edit().putBoolean(AdBlockVpnService.KEY_ENABLED, true).commit();
        BootReceiver.scheduleWatchdog(this);
        if (autoStartOn()) RevivalSync.ensure(this);
        Intent start = new Intent(this, AdBlockVpnService.class)
                .setAction(AdBlockVpnService.ACTION_START)
                .putExtra(AdBlockVpnService.EXTRA_MODE, savedMode());
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            startForegroundService(start);
        } else {
            startService(start);
        }
        handler.postDelayed(new Runnable() { @Override public void run() { refresh(); } }, 600);
    }

    private String modeNameOf(int m) {
        return m == Blocklist.MODE_SMART ? "智能拦截" : "全拦强力";
    }
    private void onClearLearned() {
        // 防误按: clearing learned records needs a second press.
        if (!armed(armClearUntil)) {
            disarmAll();
            armClearUntil = System.currentTimeMillis() + ARM_MS;
            Toast.makeText(this,
                    "防误按：再按一次才清空学习记录，不按就保留",
                    Toast.LENGTH_LONG).show();
            refresh();
            return;
        }
        disarmAll();
        AdBlockVpnService.clearLearned(this);
        Toast.makeText(this, "学习记录已清空", Toast.LENGTH_LONG).show();
        refresh();
    }
    private void onLearn() {
        disarmAll();
        java.util.List<String> added = AdBlockVpnService.learnFromRecentAd(this);
        Toast.makeText(this, added.isEmpty()
                ? "没找到可疑的广告地址。先开着看一段广告，再回来按"
                : "记住了 " + added.size() + " 个广告地址，下次拦住",
                Toast.LENGTH_LONG).show();
        refresh();
    }
    private void onRescue() {
        disarmAll();
        java.util.List<String> added = AdBlockVpnService.rescueRecentBlocked(this);
        Toast.makeText(this, added.isEmpty()
                ? "最近没有拦下的地址，不用放行"
                : "放行了 " + added.size() + " 个地址，再试试视频",
                Toast.LENGTH_LONG).show();
        refresh();
    }
    private void onSwitchMode() {
        int cur = Blocklist.normalizeMode(AdBlockVpnService.running
                ? AdBlockVpnService.currentMode : savedMode());
        int next = cur == Blocklist.MODE_FULL
                ? Blocklist.MODE_SMART : Blocklist.MODE_FULL;
        // 防误按: switching to the weaker 智能拦截 (leaks ads)
        // needs a second press; switching back to 全拦强力 is
        // one press.
        if (next == Blocklist.MODE_SMART && !armed(armModeUntil)) {
            disarmAll();
            armModeUntil = System.currentTimeMillis() + ARM_MS;
            Toast.makeText(this,
                    "防误按：再按一次才换成智能拦截（会漏广告），"
                            + "不按就保持全拦强力",
                    Toast.LENGTH_LONG).show();
            refresh();
            return;
        }
        disarmAll();
        SharedPreferences prefs =
                getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE);
        prefs.edit().putInt(AdBlockVpnService.KEY_MODE, next).apply();
        if (AdBlockVpnService.running) {
            Intent setMode = new Intent(this, AdBlockVpnService.class)
                    .setAction(AdBlockVpnService.ACTION_SET_MODE)
                    .putExtra(AdBlockVpnService.EXTRA_MODE, next);
            startService(setMode);
            boolean shapeChange = (cur == Blocklist.MODE_FULL)
                    != (next == Blocklist.MODE_FULL);
            Toast.makeText(this, shapeChange
                            ? "已换成" + modeNameOf(next) + "，正在重新连接，等几秒"
                            : "已换成" + modeNameOf(next) + "，马上生效",
                    Toast.LENGTH_LONG).show();
            handler.postDelayed(new Runnable() {
                @Override public void run() { refresh(); }
            }, 1200);
        } else {
            Toast.makeText(this, "已选" + modeNameOf(next) + "，开启后生效",
                    Toast.LENGTH_LONG).show();
        }
        refresh();
    }

    private String autoStatusText() {
        SharedPreferences prefs =
                getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE);
        long at = prefs.getLong(AdBlockVpnService.KEY_LAST_AUTO_AT, 0);
        if (at <= 0) {
            return "上次自动启动：还没等到开机/唤醒信号"
                    + " · 同步复活：" + (RevivalSync.isReady(this)
                            ? "已备好" : "未备好")
                    + " · 通知复活：" + (revivalEnabled() ? "已开" : "未开")
                    + " · 守卫：" + (guardianEnabled() ? "已开" : "未开")
                    + "\n同步复活打开软件就自动备好，不用找开关";
        }
        String action = prefs.getString(
                AdBlockVpnService.KEY_LAST_AUTO_ACTION, "系统信号");
        String result = prefs.getString(
                AdBlockVpnService.KEY_LAST_AUTO_RESULT, "");
        java.util.Calendar cal = java.util.Calendar.getInstance();
        cal.setTimeInMillis(at);
        java.util.Calendar today = java.util.Calendar.getInstance();
        boolean sameDay = cal.get(java.util.Calendar.YEAR)
                        == today.get(java.util.Calendar.YEAR)
                && cal.get(java.util.Calendar.DAY_OF_YEAR)
                        == today.get(java.util.Calendar.DAY_OF_YEAR);
        String when = new java.text.SimpleDateFormat(
                sameDay ? "HH:mm" : "MM-dd HH:mm",
                java.util.Locale.CHINA).format(new java.util.Date(at));
        boolean exact = android.os.Build.VERSION.SDK_INT < 31
                || ((android.app.AlarmManager) getSystemService(ALARM_SERVICE))
                        .canScheduleExactAlarms();
        boolean alwaysOn = prefs.getBoolean(
                AdBlockVpnService.KEY_ALWAYS_ON, false);
        long tickAt = prefs.getLong(
                AdBlockVpnService.KEY_LAST_TICK_AT, 0);
        String tick = "还没到";
        if (tickAt > 0) {
            tick = new java.text.SimpleDateFormat(
                    "HH:mm", java.util.Locale.CHINA)
                    .format(new java.util.Date(tickAt));
        }
        return "上次自动启动：" + when + " " + action + " · " + result
                + "\n自检：" + (exact ? "精确" : "普通（可能被推迟）")
                + " · 上次自检 " + tick
                + " · 常开：" + (alwaysOn ? "已开" : "未开")
                + " · 同步复活：" + (RevivalSync.isReady(this)
                        ? "已备好" : "未备好")
                + "\n通知复活：" + (revivalEnabled() ? "已开" : "未开")
                + " · 守卫：" + (guardianEnabled() ? "已开" : "未开");
    }

    // ------------------------------------------------------------------
    // Refresh from real service state
    // ------------------------------------------------------------------
    private void refresh() {
        boolean running = AdBlockVpnService.running;
        int mode = Blocklist.normalizeMode(
                running ? AdBlockVpnService.currentMode : savedMode());
        String modeName = modeNameOf(mode);

        if (running && !AdBlockVpnService.tunnelAlive()) {
            // Zombie flag over a dead tunnel: say so plainly;
            // the watchdog/revival check rebuilds it.
            statusView.setText("状态：拦截中断了，正在自己恢复");
            statusView.setTextColor(Color.rgb(0xB0, 0x23, 0x18));
            toggleButton.setText("关闭去广告");
        } else if (running) {
            boolean alwaysOn = getSharedPreferences(
                    AdBlockVpnService.PREFS, MODE_PRIVATE)
                    .getBoolean(AdBlockVpnService.KEY_ALWAYS_ON, false);
            statusView.setText("状态：正在拦截（" + modeName + "）"
                    + (alwaysOn ? " · 系统常开" : ""));
            statusView.setTextColor(Color.rgb(0x1B, 0x7A, 0x2E));
            toggleButton.setText("关闭去广告");
        } else if (!AdBlockVpnService.lastError.isEmpty()) {
            statusView.setText("状态：" + AdBlockVpnService.lastError);
            statusView.setTextColor(Color.rgb(0xB0, 0x23, 0x18));
            toggleButton.setText("开启去广告");
        } else {
            statusView.setText("状态：未开启");
            statusView.setTextColor(Color.BLACK);
            toggleButton.setText("开启去广告");
        }
        // 防误按 armed state wins over the normal labels until
        // it expires or is cancelled, so the button itself says
        // a second press is what would take effect.
        int warn = Color.rgb(0xB0, 0x23, 0x18);
        if (running && armed(armToggleUntil)) {
            toggleButton.setText("再按一次才关闭去广告（不按保持拦截）");
            toggleButton.setTextColor(warn);
        } else {
            toggleButton.setTextColor(Color.BLACK);
        }
        if (armed(armModeUntil)) {
            modeButton.setText("再按一次换成智能拦截（会漏广告）");
            modeButton.setTextColor(warn);
        } else {
            modeButton.setText("模式：" + modeName + "（按 OK 换）");
            modeButton.setTextColor(Color.BLACK);
        }
        if (armed(armAutoUntil)) {
            autoButton.setText("再按一次才关开机自动启动");
            autoButton.setTextColor(warn);
        } else {
            autoButton.setText("开机自动启动："
                    + (autoStartOn() ? "开" : "关") + "（按 OK 切换）");
            autoButton.setTextColor(Color.BLACK);
        }
        if (armed(armClearUntil)) {
            clearButton.setText("再按一次才清空学习记录");
            clearButton.setTextColor(warn);
        } else {
            clearButton.setText("清空学习记录");
            clearButton.setTextColor(Color.BLACK);
        }
        autoStatusView.setText(autoStatusText());
        AdBlockVpnService.loadLearned(this);
        learnedView.setText("已学习拦截 " + AdBlockVpnService.learnedBlockCount()
                + " 个 · 已学习放行 " + AdBlockVpnService.learnedAllowCount()
                + " 个");

        SharedPreferences prefs =
                getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE);
        long total = running ? AdBlockVpnService.totalCount.get()
                : prefs.getLong(AdBlockVpnService.KEY_TOTAL, 0);
        long blocked = running ? AdBlockVpnService.blockedCount.get()
                : prefs.getLong(AdBlockVpnService.KEY_BLOCKED, 0);
                String stats = "已拦截 " + blocked + " 个 · 共收到 " + total + " 个";
        if (mode == Blocklist.MODE_FULL) {
            stats += "\n已堵加速通道 " + AdBlockVpnService.udpDroppedCount.get() + " 个";
        }
        statsView.setText(stats);
        mainStatsView.setText("已拦截 " + blocked + " 个");

        blockedListView.setText(joinTop(AdBlockVpnService.recentBlockedList(), 4));
        queryListView.setText(joinTop(AdBlockVpnService.recentQueriesList(), 4));
    }

    private String joinTop(List<String> items, int max) {
        if (items.isEmpty()) return "还没有";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(max, items.size()); i++) {
            if (i > 0) sb.append('\n');
            sb.append(items.get(i));
        }
        return sb.toString();
    }
}
