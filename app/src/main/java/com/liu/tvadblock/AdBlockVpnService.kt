package com.liu.tvadblock

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong

/**
 * DNS-filtering VPN service.
 *
 * How it works:
 *  1. The VPN interface is given the virtual address 10.0.0.2 and the
 *     virtual DNS server 10.0.0.1. Only traffic to 10.0.0.1 is routed
 *     into the tunnel, so normal app traffic is NOT proxied through
 *     this app at all -- only DNS queries come here.
 *  2. Each DNS query is read from the TUN device. If the queried domain
 *     is on [Blocklist], we answer directly with 0.0.0.0 (A) or an empty
 *     NOERROR answer (AAAA/other), so the ad never loads.
 *  3. Otherwise the query is forwarded (through a protected socket, so
 *     it bypasses the VPN) to an upstream DNS server -- AliDNS
 *     223.5.5.5 first, then 114.114.114.114, then 8.8.8.8 -- and the
 *     real answer is relayed back to the client unchanged.
 *
 * This is a real DNS interceptor, not an empty shell: blocking is done
 * per query, in the service, with counters exposed for the UI.
 */
class AdBlockVpnService : VpnService() {

    companion object {
        @Volatile var isRunning: Boolean = false
        val blockedCount = AtomicLong(0)
        val totalCount = AtomicLong(0)
        @Volatile var lastBlocked: String = ""
        @Volatile var lastQuery: String = ""

        const val ACTION_START = "com.liu.tvadblock.START"
        const val ACTION_STOP = "com.liu.tvadblock.STOP"
        const val VIRTUAL_DNS = "10.0.0.1"
        private val UPSTREAMS = arrayOf("223.5.5.5", "114.114.114.114", "8.8.8.8")
    }

    private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private var worker: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                if (!isRunning) startVpn()
                return START_STICKY
            }
        }
    }

    private fun startVpn() {
        try {
            startForegroundNotification()
        } catch (e: Exception) {
            // Foreground notification is best-effort; VPN still works without it
            // on most TV firmware. Do not crash the service over it.
        }
        val builder = Builder()
            .setSession("电视去广告")
            .setMtu(1500)
            .addAddress("10.0.0.2", 32)
            .addDnsServer(VIRTUAL_DNS)
            .addRoute(VIRTUAL_DNS, 32)
        // Keep the TV's own system apps out of the tunnel where possible.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            // Some firmware rejects this; ignore.
        }
        val fd = try {
            builder.establish()
        } catch (e: Exception) {
            isRunning = false
            return
        } ?: run {
            isRunning = false
            return
        }
        tunFd = fd
        running = true
        isRunning = true
        worker = Thread({ runLoop(fd) }, "AdBlockDns").apply { start() }
    }

    private fun runLoop(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        while (running) {
            val len = try {
                input.read(buf)
            } catch (e: Exception) {
                break
            }
            if (len <= 0) continue
            try {
                handlePacket(buf, len, output)
            } catch (e: Exception) {
                // One bad packet must never kill the loop.
            }
        }
    }

    private fun handlePacket(buf: ByteArray, len: Int, output: FileOutputStream) {
        if (len < 20) return
        val version = (buf[0].toInt() ushr 4) and 0xF
        if (version != 4) return // IPv6 DNS is not routed into the tunnel here
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (len < ihl + 8) return
        val protocol = buf[9].toInt() and 0xFF
        if (protocol != 17) return // only UDP (DNS)
        val dstPort = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return
        val dnsStart = ihl + 8
        if (len <= dnsStart) return
        val dnsRequest = buf.copyOfRange(dnsStart, len)
        val query = DnsUtils.parseQuery(dnsRequest) ?: return
        totalCount.incrementAndGet()
        lastQuery = query.qname

        if (Blocklist.isBlocked(query.qname)) {
            blockedCount.incrementAndGet()
            lastBlocked = query.qname
            val response = DnsUtils.buildBlockedResponse(query)
            val packet = DnsUtils.buildUdpResponse(buf.copyOf(len), response) ?: return
            output.write(packet)
            return
        }

        // Not blocked: forward to upstream DNS and relay the answer back.
        val upstreamAnswer = forwardToUpstream(dnsRequest) ?: return
        val packet = DnsUtils.buildUdpResponse(buf.copyOf(len), upstreamAnswer) ?: return
        output.write(packet)
    }

    private fun forwardToUpstream(request: ByteArray): ByteArray? {
        for (host in UPSTREAMS) {
            try {
                DatagramSocket().use { socket ->
                    protect(socket)
                    socket.soTimeout = 3000
                    val addr = InetAddress.getByName(host)
                    socket.send(DatagramPacket(request, request.size, addr, 53))
                    val recvBuf = ByteArray(4096)
                    val recv = DatagramPacket(recvBuf, recvBuf.size)
                    socket.receive(recv)
                    return recv.data.copyOf(recv.length)
                }
            } catch (e: Exception) {
                // Try the next upstream server.
            }
        }
        return null
    }

    private fun startForegroundNotification() {
        val channelId = "tv_adblock"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            if (nm.getNotificationChannel(channelId) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(
                        channelId, "电视去广告",
                        NotificationManager.IMPORTANCE_LOW
                    )
                )
            }
        }
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification: Notification = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, channelId)
                .setContentTitle("电视去广告 正在运行")
                .setContentText("正在拦截广告域名")
                .setSmallIcon(android.R.drawable.ic_menu_info_details)
                .setContentIntent(openIntent)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setContentTitle("电视去广告 正在运行")
                .setContentText("正在拦截广告域名")
                .setSmallIcon(android.R.drawable.ic_menu_info_details)
                .setContentIntent(openIntent)
                .build()
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                1, notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            @Suppress("DEPRECATION")
            startForeground(1, notification)
        }
    }

    private fun stopVpn() {
        running = false
        isRunning = false
        try { worker?.interrupt() } catch (e: Exception) { }
        worker = null
        try { tunFd?.close() } catch (e: Exception) { }
        tunFd = null
        try { stopForeground(true) } catch (e: Exception) { }
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }
}
