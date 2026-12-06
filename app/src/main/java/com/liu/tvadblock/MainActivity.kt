package com.liu.tvadblock

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.KeyEvent
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Android TV main screen: large fonts, D-pad friendly.
 * One big on/off button + status text. No touchscreen needed.
 * Use the remote: Up/Down to move focus, OK to press the button.
 */
class MainActivity : Activity() {

    companion object {
        private const val REQUEST_VPN = 1001
    }

    private lateinit var statusText: TextView
    private lateinit var countText: TextView
    private lateinit var lastText: TextView
    private lateinit var toggleButton: Button
    private val handler = Handler(Looper.getMainLooper())
    private val refreshRunnable = object : Runnable {
        override fun run() {
            refreshUi()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(80, 60, 80, 60)
        }

        val title = TextView(this).apply {
            text = "电视去广告"
            textSize = 48f
            gravity = Gravity.CENTER
        }
        val subtitle = TextView(this).apply {
            text = "拦截小米系统广告和视频开屏广告\n用遥控器按 OK 键开关"
            textSize = 24f
            gravity = Gravity.CENTER
            setPadding(0, 20, 0, 40)
        }
        statusText = TextView(this).apply {
            text = "状态：未开启"
            textSize = 30f
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 20)
        }
        countText = TextView(this).apply {
            text = "已拦截 0 个广告请求"
            textSize = 24f
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 20)
        }
        lastText = TextView(this).apply {
            text = ""
            textSize = 20f
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 40)
        }
        toggleButton = Button(this).apply {
            text = "开启去广告"
            textSize = 32f
            isFocusable = true
            isFocusableInTouchMode = true
            setPadding(60, 30, 60, 30)
            setOnClickListener { toggle() }
        }
        val hint = TextView(this).apply {
            text = "名单：" + Blocklist.counts() + "\n上游 DNS：223.5.5.5 / 114.114.114.114 / 8.8.8.8"
            textSize = 18f
            gravity = Gravity.CENTER
            setPadding(0, 40, 0, 0)
        }

        root.addView(title)
        root.addView(subtitle)
        root.addView(statusText)
        root.addView(countText)
        root.addView(lastText)
        root.addView(toggleButton)
        root.addView(hint)
        setContentView(root)
        toggleButton.requestFocus()
    }

    override fun onResume() {
        super.onResume()
        refreshUi()
        handler.post(refreshRunnable)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(refreshRunnable)
    }

    // D-pad centre / Enter also triggers the focused button.
    override fun onKeyDown(keyCode: Int, event: KeyEvent?): Boolean {
        if (keyCode == KeyEvent.KEYCODE_DPAD_CENTER || keyCode == KeyEvent.KEYCODE_ENTER) {
            if (toggleButton.hasFocus()) {
                toggle()
                return true
            }
        }
        return super.onKeyDown(keyCode, event)
    }

    private fun refreshUi() {
        if (AdBlockVpnService.isRunning) {
            statusText.text = "状态：已开启，正在拦截"
            toggleButton.text = "关闭去广告"
            countText.text = "已拦截 ${AdBlockVpnService.blockedCount.get()} 个广告请求" +
                "（共收到 ${AdBlockVpnService.totalCount.get()} 个 DNS 请求）"
            lastText.text = if (AdBlockVpnService.lastBlocked.isNotEmpty()) {
                "最近拦截：${AdBlockVpnService.lastBlocked}"
            } else {
                "最近查询：${AdBlockVpnService.lastQuery}"
            }
        } else {
            statusText.text = "状态：未开启"
            toggleButton.text = "开启去广告"
            countText.text = "已拦截 ${AdBlockVpnService.blockedCount.get()} 个广告请求"
            lastText.text = ""
        }
    }

    private fun toggle() {
        if (AdBlockVpnService.isRunning) {
            val stop = Intent(this, AdBlockVpnService::class.java).apply {
                action = AdBlockVpnService.ACTION_STOP
            }
            startService(stop)
            refreshUi()
            return
        }
        // First time: Android asks the user to allow the VPN connection.
        // This system dialog must be confirmed on the TV with the remote.
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            startActivityForResult(prepare, REQUEST_VPN)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val start = Intent(this, AdBlockVpnService::class.java).apply {
            action = AdBlockVpnService.ACTION_START
        }
        startService(start)
        refreshUi()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN && resultCode == RESULT_OK) {
            startVpnService()
        }
    }
}
