package com.liu.tvadblock;

import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.Bundle;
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
 * Remote-friendly single screen: big text, two big buttons, live
 * counters and the most recent blocked / queried domains so a photo
 * of this screen shows which app the ads came from.
 */
public class MainActivity extends Activity {

    private static final int REQ_VPN = 1001;

    private TextView statusView;
    private TextView statsView;
    private TextView blockedListView;
    private TextView queryListView;
    private Button toggleButton;
    private Button modeButton;
    private Button autoButton;
    private TextView autoStatusView;
    private Button learnButton;
    private Button rescueButton;
    private TextView learnedView;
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
        setContentView(buildLayout());
        toggleButton.requestFocus();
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
        if (AutoStartPolicy.shouldAutoStart(
                enabled, auto, hasPermission, AdBlockVpnService.running)) {
            startVpnService();
        }
    }

    private boolean autoStartOn() {
        return getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE)
                .getBoolean(AdBlockVpnService.KEY_AUTO_START, true);
    }

    private void onSwitchAutoStart() {
        boolean next = !autoStartOn();
        getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE)
                .edit().putBoolean(AdBlockVpnService.KEY_AUTO_START, next).commit();
        Toast.makeText(this, next
                        ? "开机自动启动已开：关机再开，它自己开始拦截"
                        : "开机自动启动已关：每次要自己按开启",
                Toast.LENGTH_LONG).show();
        if (next) maybeAutoResume();
        refresh();
    }

    private int savedMode() {
        return getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE)
                .getInt(AdBlockVpnService.KEY_MODE, Blocklist.MODE_FULL);
    }

    private View buildLayout() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.HORIZONTAL);
        root.setBackgroundColor(Color.WHITE);
        root.setPadding(dp(40), dp(28), dp(40), dp(28));

        // Left column: title, status, buttons, mode explanation.
        LinearLayout left = new LinearLayout(this);
        left.setOrientation(LinearLayout.VERTICAL);
        root.addView(left, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 1.15f));

        left.addView(text("电视去广告 强力版", 40, true, Color.BLACK));
        left.addView(text("版本 v3.3 全拦强力 · 掉线自检恢复", 22, true, Color.rgb(0x15, 0x65, 0xC0)));
        left.addView(text("直接拦广告连接，换端口、绕私有DNS也拦\n用遥控器上下选，按 OK 确认",
                20, false, Color.DKGRAY));

        statusView = text("", 28, true, Color.BLACK);
        statusView.setPadding(0, dp(18), 0, dp(10));
        left.addView(statusView);

        toggleButton = bigButton("");
        toggleButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onToggle(); }
        });
        left.addView(toggleButton);

        modeButton = bigButton("");
        modeButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onSwitchMode(); }
        });
        LinearLayout.LayoutParams modeParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(76));
        modeParams.topMargin = dp(16);
        left.addView(modeButton, modeParams);

        autoButton = bigButton("");
        autoButton.setTextSize(24);
        autoButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onSwitchAutoStart(); }
        });
        LinearLayout.LayoutParams autoParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(64));
        autoParams.topMargin = dp(12);
        left.addView(autoButton, autoParams);

        autoStatusView = text("", 18, false, Color.DKGRAY);
        autoStatusView.setPadding(0, dp(8), dp(24), 0);
        left.addView(autoStatusView);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rowParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(72));
        rowParams.topMargin = dp(14);
        learnButton = bigButton("刚才有广告");
        learnButton.setTextSize(22);
        learnButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onLearn(); }
        });
        rescueButton = bigButton("视频打不开");
        rescueButton.setTextSize(22);
        rescueButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onRescue(); }
        });
        row.addView(learnButton, new LinearLayout.LayoutParams(0, dp(72), 1f));
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(0, dp(72), 1f);
        rp.leftMargin = dp(14);
        row.addView(rescueButton, rp);
        left.addView(row, rowParams);

        learnedView = text("", 18, false, Color.DKGRAY);
        learnedView.setPadding(0, dp(10), dp(24), 0);
        learnedView.setFocusable(true);
        learnedView.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                AdBlockVpnService.clearLearned(MainActivity.this);
                Toast.makeText(MainActivity.this, "学习记录已清空", Toast.LENGTH_LONG).show();
                refresh();
            }
        });
        left.addView(learnedView);

        TextView modeExplain = text(
                "全拦强力（默认）：直接拦广告连接，换端口也查，"
                        + "私有DNS绕过和加速通道一律堵掉。"
                        + "个别应用受影响就换智能拦截。\n"
                        + "刚才有广告：看到插播后回来按一下，下次拦住。\n"
                        + "视频打不开：正片黑屏时按一下，放行拦错的。",
                18, false, Color.DKGRAY);
        modeExplain.setPadding(0, dp(16), dp(24), 0);
        left.addView(modeExplain);

        TextView note = text(
                "说明：和正片拼在同一条流里的插播，靠拦连接也拦不住，这不是没开对。"
                        + "关掉开关后，电视恢复正常上网。",
                17, false, Color.GRAY);
        note.setPadding(0, dp(14), dp(24), 0);
        left.addView(note);

        // Right column: counters and recent domains.
        LinearLayout right = new LinearLayout(this);
        right.setOrientation(LinearLayout.VERTICAL);
        right.setPadding(dp(28), 0, 0, 0);
        root.addView(right, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 1f));

        statsView = text("", 26, true, Color.BLACK);
        right.addView(statsView);

        right.addView(sectionTitle("最近拦下的广告地址："));
        blockedListView = monoText();
        right.addView(blockedListView);

        right.addView(sectionTitle("最近查询的地址（拍照发回来能看出是哪个 App）："));
        queryListView = monoText();
        right.addView(queryListView);

        return root;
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
        TextView tv = text(s, 20, true, Color.BLACK);
        tv.setPadding(0, dp(20), 0, dp(6));
        return tv;
    }

    private TextView monoText() {
        TextView tv = new TextView(this);
        tv.setTextSize(17);
        tv.setTextColor(Color.rgb(0x33, 0x33, 0x33));
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setLineSpacing(0, 1.2f);
        return tv;
    }

    private Button bigButton(String s) {
        Button b = new Button(this);
        b.setText(s);
        b.setTextSize(26);
        b.setAllCaps(false);
        b.setFocusable(true);
        b.setGravity(Gravity.CENTER);
        b.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(84)));
        return b;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------
    private void onToggle() {
        if (AdBlockVpnService.running) {
            getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE)
                    .edit().putBoolean(AdBlockVpnService.KEY_ENABLED, false).commit();
            Intent stop = new Intent(this, AdBlockVpnService.class)
                    .setAction(AdBlockVpnService.ACTION_STOP);
            startService(stop);
            Toast.makeText(this, "已关闭，电视恢复正常上网", Toast.LENGTH_LONG).show();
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
        return m == Blocklist.MODE_FULL ? "全拦强力"
                : m == Blocklist.MODE_SMART ? "智能拦截"
                : m == Blocklist.MODE_STRONG ? "强力全面" : "标准";
    }
    private void onLearn() {
        java.util.List<String> added = AdBlockVpnService.learnFromRecentAd(this);
        Toast.makeText(this, added.isEmpty()
                ? "没找到可疑的广告地址。先开着看一段广告，再回来按"
                : "记住了 " + added.size() + " 个广告地址，下次拦住",
                Toast.LENGTH_LONG).show();
        refresh();
    }
    private void onRescue() {
        java.util.List<String> added = AdBlockVpnService.rescueRecentBlocked(this);
        Toast.makeText(this, added.isEmpty()
                ? "最近没有拦下的地址，不用放行"
                : "放行了 " + added.size() + " 个地址，再试试视频",
                Toast.LENGTH_LONG).show();
        refresh();
    }
    private void onSwitchMode() {
        int cur = AdBlockVpnService.running ? AdBlockVpnService.currentMode : savedMode();
        int next = cur == Blocklist.MODE_FULL ? Blocklist.MODE_SMART
                : cur == Blocklist.MODE_SMART ? Blocklist.MODE_STRONG
                : cur == Blocklist.MODE_STRONG ? Blocklist.MODE_STANDARD
                : Blocklist.MODE_FULL;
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
            return "上次自动启动：还没等到开机/唤醒信号";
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
        return "上次自动启动：" + when + " " + action + " · " + result;
    }

    // ------------------------------------------------------------------
    // Refresh from real service state
    // ------------------------------------------------------------------
    private void refresh() {
        boolean running = AdBlockVpnService.running;
        int mode = running ? AdBlockVpnService.currentMode : savedMode();
        String modeName = modeNameOf(mode);

        if (running) {
            statusView.setText("状态：正在拦截（" + modeName + "）");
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
        modeButton.setText("模式：" + modeName + "（按 OK 换下一个）");
        autoButton.setText("开机自动启动：" + (autoStartOn() ? "开" : "关")
                + "（按 OK 切换）");
        autoStatusView.setText(autoStatusText());
        AdBlockVpnService.loadLearned(this);
        learnedView.setText("已学习拦截 " + AdBlockVpnService.learnedBlockCount()
                + " 个 · 已学习放行 " + AdBlockVpnService.learnedAllowCount()
                + " 个（点这里清空学习记录）");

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

        blockedListView.setText(joinTop(AdBlockVpnService.recentBlockedList(), 5));
        queryListView.setText(joinTop(AdBlockVpnService.recentQueriesList(), 5));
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
