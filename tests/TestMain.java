import com.liu.tvadblock.AutoStartPolicy;
import com.liu.tvadblock.Blocklist;
import com.liu.tvadblock.DnsPacket;
import com.liu.tvadblock.FirstFlight;
import com.liu.tvadblock.FullTunnel;
import com.liu.tvadblock.IpPacket;

import java.io.ByteArrayOutputStream;
import java.util.HashSet;
import java.util.Set;

/** Desktop JVM tests: blocklist, DNS, first-flight inspection,
 *  packet building/checksums and the full-tunnel engine. */
public class TestMain {
    private static int passed = 0;
    private static int failed = 0;

    private static void check(String label, boolean actual, boolean expected) {
        if (actual == expected) {
            passed++;
        } else {
            failed++;
            System.out.println("FAIL: " + label + " expected=" + expected + " actual=" + actual);
        }
    }

    private static void checkEq(String label, Object actual, Object expected) {
        if (expected.equals(actual)) {
            passed++;
        } else {
            failed++;
            System.out.println("FAIL: " + label + " expected=" + expected + " actual=" + actual);
        }
    }

    private static byte[] buildQuery(String name, int qtype) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x12); out.write(0x34);          // ID
        out.write(0x01); out.write(0x00);          // RD
        out.write(0); out.write(1);                // QDCOUNT
        out.write(0); out.write(0);
        out.write(0); out.write(0);
        out.write(0); out.write(0);
        for (String label : name.split("\\.")) {
            out.write(label.length());
            for (char c : label.toCharArray()) out.write(c);
        }
        out.write(0);
        out.write((qtype >> 8) & 0xFF); out.write(qtype & 0xFF);
        out.write(0); out.write(1);                // IN
        return out.toByteArray();
    }

    private static void writeName(ByteArrayOutputStream out, String name) {
        for (String label : name.split("\\.")) {
            out.write(label.length());
            for (char c : label.toCharArray()) out.write(c);
        }
        out.write(0);
    }

    private static byte[] buildDnsCnameResponse() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x12); out.write(0x34);
        out.write(0x81); out.write(0x80);          // response, RD+RA
        out.write(0); out.write(1);                // QDCOUNT
        out.write(0); out.write(2);                // ANCOUNT
        out.write(0); out.write(0);
        out.write(0); out.write(0);
        writeName(out, "www.example.com");
        out.write(0); out.write(1);                // A
        out.write(0); out.write(1);                // IN
        // Answer 1: CNAME www.example.com -> tracker.example.net
        out.write(0xC0); out.write(0x0C);
        out.write(0); out.write(5);                // CNAME
        out.write(0); out.write(1);
        out.write(0); out.write(0); out.write(1); out.write(44); // TTL 300
        ByteArrayOutputStream target = new ByteArrayOutputStream();
        writeName(target, "tracker.example.net");
        byte[] targetBytes = target.toByteArray();
        out.write((targetBytes.length >> 8) & 0xFF);
        out.write(targetBytes.length & 0xFF);
        out.write(targetBytes, 0, targetBytes.length);
        // Answer 2: A tracker.example.net -> 1.2.3.4
        writeName(out, "tracker.example.net");
        out.write(0); out.write(1);
        out.write(0); out.write(1);
        out.write(0); out.write(0); out.write(1); out.write(44);
        out.write(0); out.write(4);
        out.write(1); out.write(2); out.write(3); out.write(4);
        return out.toByteArray();
    }

    // ------------------------------------------------------------------
    // v3.0 helpers: synthetic ClientHello, client packet builder,
    // fake-TUN capture for FullTunnel integration tests.
    // ------------------------------------------------------------------
    private static byte[] buildClientHello(String host, boolean withSni) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x03); body.write(0x03);              // client_version
        for (int i = 0; i < 32; i++) body.write(i);      // random
        body.write(0);                                   // session_id len
        body.write(0); body.write(2);                    // cipher_suites len
        body.write(0x13); body.write(0x01);
        body.write(1); body.write(0);                    // compression
        ByteArrayOutputStream ext = new ByteArrayOutputStream();
        if (withSni) {
            byte[] name = host.getBytes(java.nio.charset.Charset.forName("US-ASCII"));
            int entryLen = 3 + name.length;
            ext.write(0); ext.write(0);                  // type server_name
            ext.write(((entryLen + 2) >> 8) & 0xFF); ext.write((entryLen + 2) & 0xFF);
            ext.write((entryLen >> 8) & 0xFF); ext.write(entryLen & 0xFF);
            ext.write(0);                                // host_name
            ext.write((name.length >> 8) & 0xFF); ext.write(name.length & 0xFF);
            ext.write(name, 0, name.length);
        } else {
            ext.write(0); ext.write(0x10);               // ALPN, empty
            ext.write(0); ext.write(0);
        }
        byte[] extBytes = ext.toByteArray();
        body.write((extBytes.length >> 8) & 0xFF); body.write(extBytes.length & 0xFF);
        body.write(extBytes, 0, extBytes.length);
        byte[] bodyBytes = body.toByteArray();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x16); out.write(0x03); out.write(0x01);
        int recLen = 4 + bodyBytes.length;
        out.write((recLen >> 8) & 0xFF); out.write(recLen & 0xFF);
        out.write(1);                                    // ClientHello
        out.write((bodyBytes.length >> 16) & 0xFF);
        out.write((bodyBytes.length >> 8) & 0xFF);
        out.write(bodyBytes.length & 0xFF);
        out.write(bodyBytes, 0, bodyBytes.length);
        return out.toByteArray();
    }

    private static byte[] ip4(String s) {
        String[] parts = s.split("\\.");
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) out[i] = (byte) Integer.parseInt(parts[i]);
        return out;
    }

    private static byte[] clientTcp(String dstIp, int srcPort, int dstPort,
                                    long seq, long ack, int flags, byte[] data) {
        byte[] src = ip4("10.0.0.2");
        byte[] dst = ip4(dstIp);
        byte[] seg = IpPacket.buildTcpSegment(4, src, dst, srcPort, dstPort,
                seq, ack, flags, 65535,
                (flags & IpPacket.TCP_SYN) != 0 ? 1460 : 0,
                data, 0, data == null ? 0 : data.length);
        return IpPacket.build(4, src, dst, IpPacket.PROTO_TCP, seg);
    }

    private static byte[] clientUdp(String dstIp, int srcPort, int dstPort, byte[] data) {
        byte[] src = ip4("10.0.0.2");
        byte[] dst = ip4(dstIp);
        byte[] dg = IpPacket.buildUdpDatagram(4, src, dst, srcPort, dstPort,
                data, 0, data.length);
        return IpPacket.build(4, src, dst, IpPacket.PROTO_UDP, dg);
    }

    /** Captures packets the engine writes back to the fake TUN. */
    private static final class Capture implements FullTunnel.TunWriter {
        final java.util.List<byte[]> packets =
                java.util.Collections.synchronizedList(new java.util.ArrayList<byte[]>());
        @Override public void write(byte[] packet) { packets.add(packet); }

        IpPacket.TcpSegment findTcp(int clientPort, int flagMask) {
            synchronized (packets) {
                for (byte[] p : packets) {
                    IpPacket.Header h = IpPacket.parse(p, p.length);
                    if (h == null || h.protocol != IpPacket.PROTO_TCP) continue;
                    IpPacket.TcpSegment s = IpPacket.parseTcp(p, h);
                    if (s != null && s.dstPort == clientPort
                            && (s.flags & flagMask) == flagMask) return s;
                }
            }
            return null;
        }

        String tcpData(int clientPort) {
            StringBuilder sb = new StringBuilder();
            synchronized (packets) {
                for (byte[] p : packets) {
                    IpPacket.Header h = IpPacket.parse(p, p.length);
                    if (h == null || h.protocol != IpPacket.PROTO_TCP) continue;
                    IpPacket.TcpSegment s = IpPacket.parseTcp(p, h);
                    if (s != null && s.dstPort == clientPort && s.dataLength > 0) {
                        sb.append(new String(p, s.dataOffset, s.dataLength,
                                java.nio.charset.Charset.forName("ISO-8859-1")));
                    }
                }
            }
            return sb.toString();
        }

        byte[] findUdpData(int clientPort) {
            synchronized (packets) {
                for (byte[] p : packets) {
                    IpPacket.Header h = IpPacket.parse(p, p.length);
                    if (h == null || h.protocol != IpPacket.PROTO_UDP) continue;
                    IpPacket.UdpDatagram d = IpPacket.parseUdp(p, h);
                    if (d != null && d.dstPort == clientPort) {
                        return IpPacket.slice(p, d.dataOffset, d.dataLength);
                    }
                }
            }
            return null;
        }
    }

    /** In-memory echo transport: write() queues the same bytes back
     *  for read(); after shutdownOutput() reads return -1 once drained. */
    private static final class FakeTcp implements FullTunnel.TcpTransport {
        final java.util.ArrayDeque<byte[]> toRead = new java.util.ArrayDeque<>();
        boolean outputShutdown;
        @Override public java.net.Socket socket() { return null; }
        @Override public boolean connect(java.net.InetSocketAddress a) { return true; }
        @Override public boolean finishConnect() { return true; }
        @Override public int read(java.nio.ByteBuffer buf) {
            byte[] head = toRead.peekFirst();
            if (head == null) return outputShutdown ? -1 : 0;
            int n = Math.min(head.length, buf.remaining());
            buf.put(head, 0, n);
            toRead.pollFirst();
            if (n < head.length) {
                toRead.addFirst(IpPacket.slice(head, n, head.length - n));
            }
            return n;
        }
        @Override public int write(java.nio.ByteBuffer buf) {
            byte[] data = new byte[buf.remaining()];
            buf.get(data);
            toRead.addLast(data);
            return data.length;
        }
        @Override public void shutdownOutput() { outputShutdown = true; }
        @Override public void close() {}
        @Override public java.nio.channels.SelectionKey register(
                java.nio.channels.Selector sel, int ops, Object att) { return null; }
    }

    private static final class FakeUdp implements FullTunnel.UdpTransport {
        final java.util.ArrayDeque<byte[]> toRead = new java.util.ArrayDeque<>();
        @Override public java.net.DatagramSocket socket() { return null; }
        @Override public void connect(java.net.InetSocketAddress a) {}
        @Override public int read(java.nio.ByteBuffer buf) {
            byte[] head = toRead.pollFirst();
            if (head == null) return 0;
            int n = Math.min(head.length, buf.remaining());
            buf.put(head, 0, n);
            return n;
        }
        @Override public int write(java.nio.ByteBuffer buf) {
            byte[] data = new byte[buf.remaining()];
            buf.get(data);
            toRead.addLast(data);
            return data.length;
        }
        @Override public void close() {}
        @Override public java.nio.channels.SelectionKey register(
                java.nio.channels.Selector sel, int ops, Object att) { return null; }
    }

    private static final FullTunnel.TransportFactory FAKE_FACTORY =
            new FullTunnel.TransportFactory() {
                @Override public FullTunnel.TcpTransport openTcp() { return new FakeTcp(); }
                @Override public FullTunnel.UdpTransport openUdp() { return new FakeUdp(); }
            };

    private interface Condition { boolean ok(); }

    private static boolean waitFor(Condition cond, long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (cond.ok()) return true;
            try { Thread.sleep(20); } catch (InterruptedException e) { return false; }
        }
        return cond.ok();
    }

    public static void main(String[] args) {
        int std = Blocklist.MODE_STANDARD;
        int strong = Blocklist.MODE_STRONG;
        int smart = Blocklist.MODE_SMART;

        // v3.10: only 全拦强力 / 智能拦截 remain; old saved modes
        // （普通/标准）and unknown values fall back to 全拦强力.
        check("normalize full", Blocklist.normalizeMode(
                Blocklist.MODE_FULL) == Blocklist.MODE_FULL, true);
        check("normalize smart", Blocklist.normalizeMode(
                smart) == smart, true);
        check("normalize strong->full", Blocklist.normalizeMode(
                strong) == Blocklist.MODE_FULL, true);
        check("normalize std->full", Blocklist.normalizeMode(
                std) == Blocklist.MODE_FULL, true);
        check("normalize unknown->full", Blocklist.normalizeMode(
                99) == Blocklist.MODE_FULL, true);

        // --- Verified ad hosts blocked in both modes ---
        check("cupid iqiyi std", Blocklist.isBlocked("t7z.cupid.iqiyi.com", std), true);
        check("cupid gitv std", Blocklist.isBlocked("t7z.cupid.ptqy.gitv.tv", std), true);
        check("gdt std", Blocklist.isBlocked("mi.gdt.qq.com", std), true);
        check("l.qq std", Blocklist.isBlocked("lives.l.qq.com", std), true);
        check("atm youku std", Blocklist.isBlocked("val.atm.youku.com", std), true);
        check("cad youku std", Blocklist.isBlocked("cad.youku.com", std), true);
        check("da mgtv std", Blocklist.isBlocked("video.da.mgtv.com", std), true);
        check("da hunantv std", Blocklist.isBlocked("da.hunantv.com", std), true);
        check("cm bilibili std", Blocklist.isBlocked("cm.bilibili.com", std), true);
        check("xiaomi ad std", Blocklist.isBlocked("api.ad.xiaomi.com", std), true);
        check("xiaomi pandora std", Blocklist.isBlocked("mishop.pandora.xiaomi.com", std), true);
        check("pangolin std", Blocklist.isBlocked("api-access.pangolin-sdk-toutiao.com", std), true);
        check("kuaishou std", Blocklist.isBlocked("open.e.kuaishou.com", std), true);
        check("baidu mobads std", Blocklist.isBlocked("mobads.baidu.com", std), true);
        check("doubleclick std", Blocklist.isBlocked("googleads.g.doubleclick.net", std), true);
        check("atanx std", Blocklist.isBlocked("atanx.alicdn.com", std), true);
        // v2.2: iQiyi/Qiyiguo HTTPDNS+DoH side channels blocked in all modes
        check("iqiyi doh std", Blocklist.isBlocked("doh.iqiyi.com", std), true);
        check("qiyiguo doh std", Blocklist.isBlocked("doh.ptqy.gitv.tv", std), true);
        check("iqiyi dns std", Blocklist.isBlocked("dns.iqiyi.com", std), true);
        check("iqiyi dns pic std", Blocklist.isBlocked("dns.qiyipic.iqiyi.com", std), true);
        check("iqiyi msg std", Blocklist.isBlocked("msg.iqiyi.com", std), true);
        check("qiyiguo msg std", Blocklist.isBlocked("msg.video.ptqy.gitv.tv", std), true);
        check("net-cross std", Blocklist.isBlocked("net-cross.ptqy.gitv.tv", std), true);
        check("gstat std", Blocklist.isBlocked("gstat.ptmi.gitv.tv", std), true);
        check("mitvos adx std", Blocklist.isBlocked("adx.v.mitvos.com", std), true);
        check("miui tracking std", Blocklist.isBlocked("tracking.miui.com", std), true);
        check("smart unknown httpdns", Blocklist.isBlocked("httpdns.example.com", smart), true);
        check("smart unknown doh", Blocklist.isBlocked("doh.example.com", smart), true);
        check("std unknown httpdns passes", Blocklist.isBlocked("httpdns.example.com", std), false);

        // --- Main sites / CDN / login / payment must pass ---
        check("v.qq pass", Blocklist.isBlocked("v.qq.com", std), false);
        check("iqiyi main pass", Blocklist.isBlocked("www.iqiyi.com", std), false);
        check("iqiyi pic pass", Blocklist.isBlocked("pic0.iqiyipic.com", std), false);
        check("youku main pass", Blocklist.isBlocked("v.youku.com", std), false);
        check("youku acs pass", Blocklist.isBlocked("acs.youku.com", std), false);
        check("youku drm pass", Blocklist.isBlocked("drm-license.youku.com", std), false);
        check("cibntv stream pass", Blocklist.isBlocked("valipl.cp31.ott.cibntv.net", std), false);
        check("alicdn pass", Blocklist.isBlocked("g.alicdn.com", std), false);
        check("alikunlun pass", Blocklist.isBlocked("acg.youku.com.w.alikunlun.com", std), false);
        check("mgtv main pass", Blocklist.isBlocked("www.mgtv.com", std), false);
        check("tb.mgtv rescued", Blocklist.isBlocked("tb.mgtv.com", strong), false);
        check("bilibili main pass", Blocklist.isBlocked("www.bilibili.com", std), false);
        check("hdslb pass", Blocklist.isBlocked("i0.hdslb.com", std), false);
        check("bilivideo pass", Blocklist.isBlocked("upos-sz.bilivideo.com", std), false);
        check("tenpay pass", Blocklist.isBlocked("wx.tenpay.com", std), false);
        check("alipay auth pass", Blocklist.isBlocked("auth.alipay.com", std), false);
        check("xiaomi account pass", Blocklist.isBlocked("account.xiaomi.com", std), false);
        check("random site pass std", Blocklist.isBlocked("www.example.com", std), false);
        check("random site pass strong", Blocklist.isBlocked("www.example.com", strong), false);

        // --- Normalization: case, trailing dot, spaces ---
        check("uppercase", Blocklist.isBlocked("API.AD.XIAOMI.COM", std), true);
        check("trailing dot", Blocklist.isBlocked("cupid.iqiyi.com.", std), true);
        check("spaces", Blocklist.isBlocked("  mi.gdt.qq.com  ", std), true);
        check("empty", Blocklist.isBlocked("", std), false);
        check("no dot", Blocklist.isBlocked("localhost", strong), false);

        // --- Strong-only behaviour ---
        check("keyword ad.* strong", Blocklist.isBlocked("ad.coocaa.com", strong), true);
        check("keyword ad.* std passes", Blocklist.isBlocked("ad.coocaa.com", std), false);
        check("keyword *.ad.* strong", Blocklist.isBlocked("ssp.ad.tcl.com", strong), true);
        check("keyword ads-normal strong",
                Blocklist.isBlocked("ads12-normal-lq.zijieapi.com", strong), true);
        check("strong extra bugly", Blocklist.isBlocked("android.bugly.qq.com", strong), true);
        check("bugly std passes", Blocklist.isBlocked("android.bugly.qq.com", std), false);
        check("strong extra snssdk", Blocklist.isBlocked("is.snssdk.com", std), true);
        check("strong keeps main pass", Blocklist.isBlocked("www.iqiyi.com", strong), false);
        check("strong keeps stream pass",
                Blocklist.isBlocked("valipl.cp31.ott.cibntv.net", strong), false);

        // --- Smart mode: recognises ad hosts not on any list ---
        check("smart ad.* unknown brand", Blocklist.isBlocked("ad.coocaa.com", smart), true);
        check("smart ads subdomain of main site",
                Blocklist.isBlocked("ads.video.example.com", smart), true);
        check("smart ad under whitelisted main",
                Blocklist.isBlocked("ad.iqiyi.com", smart), true);
        check("smart tracker under whitelisted main",
                Blocklist.isBlocked("tracker.iqiyi.com", smart), true);
        check("smart ssp label", Blocklist.isBlocked("ssp.tcl.com", smart), true);
        check("smart dsp label", Blocklist.isBlocked("dsp.example.net", smart), true);
        check("smart promo label", Blocklist.isBlocked("promo.example.net", smart), true);
        check("smart ad- prefix", Blocklist.isBlocked("ad-server.example.net", smart), true);
        check("smart ads12-normal",
                Blocklist.isBlocked("ads12-normal-lq.zijieapi.com", smart), true);
        check("smart keeps main pass", Blocklist.isBlocked("www.iqiyi.com", smart), false);
        check("smart keeps youku pass", Blocklist.isBlocked("v.youku.com", smart), false);
        check("smart keeps stream pass",
                Blocklist.isBlocked("valipl.cp31.ott.cibntv.net", smart), false);
        check("smart keeps bilivideo pass",
                Blocklist.isBlocked("upos-sz.bilivideo.com", smart), false);
        check("smart stat cdn node passes",
                Blocklist.isBlocked("stat.bilivideo.com", smart), false);
        check("smart ad cdn label blocks",
                Blocklist.isBlocked("ad.bilivideo.com", smart), true);
        check("smart stat unknown passes (weak signal)",
                Blocklist.isBlocked("stat.example.com", smart), false);
        check("strong stat unknown blocks",
                Blocklist.isBlocked("stat.example.com", strong), true);
        check("smart downloads passes",
                Blocklist.isBlocked("downloads.example.com", smart), false);
        check("smart passport protected",
                Blocklist.isBlocked("passport.iqiyi.com", smart), false);
        check("smart tenpay protected",
                Blocklist.isBlocked("wx.tenpay.com", smart), false);
        check("smart tb.mgtv protected",
                Blocklist.isBlocked("tb.mgtv.com", smart), false);
        check("smart drm protected",
                Blocklist.isBlocked("drm-license.youku.com", smart), false);
        check("smart random pass", Blocklist.isBlocked("www.example.com", smart), false);
        check("smart listed ad still blocks",
                Blocklist.isBlocked("t7z.cupid.iqiyi.com", smart), true);

        // --- Learned hosts from user feedback ---
        Set<String> learnedBlock = new HashSet<>();
        learnedBlock.add("stat.example.com");
        Set<String> learnedAllow = new HashSet<>();
        check("learned block applies in smart",
                Blocklist.isBlocked("stat.example.com", smart, learnedBlock, learnedAllow), true);
        check("learned block applies in standard",
                Blocklist.isBlocked("stat.example.com", std, learnedBlock, learnedAllow), true);
        learnedAllow.add("cupid.iqiyi.com");
        check("learned allow rescues listed host",
                Blocklist.isBlocked("cupid.iqiyi.com", smart, learnedBlock, learnedAllow), false);
        check("learned allow rescues subdomain",
                Blocklist.isBlocked("t7z.cupid.iqiyi.com", smart, learnedBlock, learnedAllow), false);
        learnedBlock.add("t7z.cupid.iqiyi.com");
        check("longer learned block wins over allow",
                Blocklist.isBlocked("t7z.cupid.iqiyi.com", smart, learnedBlock, learnedAllow), true);

        // --- Learn candidates ---
        check("candidate stat host", Blocklist.isLearnCandidate("stat.example.com"), true);
        check("candidate ad host", Blocklist.isLearnCandidate("ad.example.com"), true);
        check("candidate main site no", Blocklist.isLearnCandidate("www.iqiyi.com"), false);
        check("candidate stream no",
                Blocklist.isLearnCandidate("valipl.cp31.ott.cibntv.net"), false);
        check("candidate passport no",
                Blocklist.isLearnCandidate("passport.iqiyi.com"), false);
        check("candidate stat cdn no",
                Blocklist.isLearnCandidate("stat.bilivideo.com"), false);
        check("candidate random no", Blocklist.isLearnCandidate("www.example.com"), false);
        checkEq("score ad label", Blocklist.suspicionScore("ad.example.com"), 100);
        checkEq("score random", Blocklist.suspicionScore("www.example.com"), 0);

        // --- DNS packet parsing ---
        byte[] queryA = buildQuery("cupid.iqiyi.com", DnsPacket.TYPE_A);
        DnsPacket.Question q = DnsPacket.parseQuestion(queryA, queryA.length);
        check("parse non-null", q != null, true);
        checkEq("parse name", q.name, "cupid.iqiyi.com");
        checkEq("parse qtype A", q.qtype, DnsPacket.TYPE_A);

        byte[] respA = DnsPacket.buildBlockedResponse(queryA, queryA.length);
        check("resp A non-null", respA != null, true);
        checkEq("resp A id hi", respA[0] & 0xFF, 0x12);
        checkEq("resp A QR set", (respA[2] & 0x80) != 0, true);
        checkEq("resp A rcode NOERROR", respA[3] & 0x0F, 0);
        checkEq("resp A ancount", ((respA[6] & 0xFF) << 8) | (respA[7] & 0xFF), 1);
        // Last 4 bytes are the A record address 0.0.0.0
        checkEq("resp A addr 0.0.0.0",
                (respA[respA.length - 4] | respA[respA.length - 3]
                        | respA[respA.length - 2] | respA[respA.length - 1]) & 0xFF, 0);
        // TTL bytes before rdlen: ... 00 00 00 3C 00 04
        checkEq("resp A ttl 60", respA[respA.length - 7] & 0xFF, 60);

        byte[] queryAAAA = buildQuery("mi.gdt.qq.com", DnsPacket.TYPE_AAAA);
        byte[] respAAAA = DnsPacket.buildBlockedResponse(queryAAAA, queryAAAA.length);
        check("resp AAAA non-null", respAAAA != null, true);
        checkEq("resp AAAA rdlen 16",
                ((respAAAA[respAAAA.length - 18] & 0xFF) << 8)
                        | (respAAAA[respAAAA.length - 17] & 0xFF), 16);
        int sum = 0;
        for (int i = respAAAA.length - 16; i < respAAAA.length; i++) sum |= respAAAA[i];
        checkEq("resp AAAA addr ::", sum & 0xFF, 0);

        // Other qtype (TXT=16): NODATA, ancount 0
        byte[] queryTxt = buildQuery("cupid.iqiyi.com", 16);
        byte[] respTxt = DnsPacket.buildBlockedResponse(queryTxt, queryTxt.length);
        checkEq("resp TXT ancount 0",
                ((respTxt[6] & 0xFF) << 8) | (respTxt[7] & 0xFF), 0);

        // Malformed inputs
        check("parse short null", DnsPacket.parseQuestion(new byte[5], 5) == null, true);
        check("parse truncated null",
                DnsPacket.parseQuestion(queryA, 14) == null, true);
        check("blocked malformed null",
                DnsPacket.buildBlockedResponse(new byte[3], 3) == null, true);

        // --- v3.0 全拦强力 mode matching = strong list + threshold ---
        int full = Blocklist.MODE_FULL;
        check("full cupid blocks", Blocklist.isBlocked("t7z.cupid.ptqy.gitv.tv", full), true);
        check("full stat unknown blocks", Blocklist.isBlocked("stat.example.com", full), true);
        check("full doh blocks", Blocklist.isBlocked("doh.ptqy.gitv.tv", full), true);
        check("full iqiyi main pass", Blocklist.isBlocked("www.iqiyi.com", full), false);
        check("full passport pass", Blocklist.isBlocked("passport.iqiyi.com", full), false);
        check("full stream pass",
                Blocklist.isBlocked("valipl.cp31.ott.cibntv.net", full), false);
        check("full random pass", Blocklist.isBlocked("www.example.com", full), false);
        check("private dns google blocks",
                Blocklist.isBlocked("dns.google", full), true);
        check("private dns alidns blocks",
                Blocklist.isBlocked("dns.alidns.com", full), true);
        check("oceanengine blocks",
                Blocklist.isBlocked("ad.oceanengine.com", full), true);
        check("interstitial label blocks",
                Blocklist.isBlocked("interstitial.example.com", full), true);
        check("cname tracker target blocks",
                Blocklist.isBlockedCnameTarget(
                        "tracker.example.net", null, null), true);
        check("cname cupid target blocks",
                Blocklist.isBlockedCnameTarget(
                        "x.cupid.iqiyi.com", null, null), true);
        check("cname weak stat target passes",
                Blocklist.isBlockedCnameTarget(
                        "stat.example.net", null, null), false);
        byte[] cnameResp = buildDnsCnameResponse();
        java.util.List<DnsPacket.Answer> answers =
                DnsPacket.parseAnswers(cnameResp, cnameResp.length);
        checkEq("dns answers parsed", answers.size(), 2);
        check("dns cname target parsed", answers.size() == 2
                && "tracker.example.net".equals(answers.get(0).target), true);
        check("dns a address parsed", answers.size() == 2
                && answers.get(1).address != null
                && answers.get(1).address.length == 4
                && answers.get(1).address[0] == 1, true);

        // --- FirstFlight: TLS SNI, incl. fragmented first flight ---
        byte[] hello = buildClientHello("t7z.cupid.ptqy.gitv.tv", true);
        FirstFlight ff = new FirstFlight(443);
        int half = hello.length / 2;
        checkEq("sni fragmented need more", ff.feed(hello, 0, half), FirstFlight.NEED_MORE);
        checkEq("sni fragmented host", ff.feed(hello, half, hello.length - half),
                FirstFlight.HOST);
        checkEq("sni value", ff.host, "t7z.cupid.ptqy.gitv.tv");
        byte[] helloNoSni = buildClientHello("www.iqiyi.com", false);
        FirstFlight ff2 = new FirstFlight(443);
        checkEq("tls no sni", ff2.feed(helloNoSni, 0, helloNoSni.length),
                FirstFlight.NO_HOST);
        FirstFlight ff3 = new FirstFlight(443);
        byte[] notTls = "GET / HTTP/1.1\r\n\r\n".getBytes(
                java.nio.charset.Charset.forName("US-ASCII"));
        checkEq("443 not tls", ff3.feed(notTls, 0, notTls.length), FirstFlight.NO_HOST);
        FirstFlight ff4 = new FirstFlight(8443);
        checkEq("8443 tls sni inspected",
                ff4.feed(hello, 0, hello.length), FirstFlight.HOST);
        checkEq("8443 sni value", ff4.host, "t7z.cupid.ptqy.gitv.tv");
        FirstFlight ff5 = new FirstFlight(18080);
        byte[] binary = new byte[]{0x01, 0x02, 0x03, 0x04};
        checkEq("other port binary no host",
                ff5.feed(binary, 0, binary.length), FirstFlight.NO_HOST);
        FirstFlight ff6 = new FirstFlight(8080);
        byte[] http8080 = "GET / HTTP/1.1\r\nHost: api.ad.xiaomi.com:8080\r\n\r\n"
                .getBytes(java.nio.charset.Charset.forName("US-ASCII"));
        checkEq("8080 http host inspected",
                ff6.feed(http8080, 0, http8080.length), FirstFlight.HOST);
        checkEq("8080 host value", ff6.host, "api.ad.xiaomi.com");

        // --- FirstFlight: HTTP Host ---
        FirstFlight fh = new FirstFlight(80);
        byte[] httpPart = "GET /ad HTTP/1.1\r\nHo".getBytes(
                java.nio.charset.Charset.forName("US-ASCII"));
        checkEq("http fragmented need more", fh.feed(httpPart, 0, httpPart.length),
                FirstFlight.NEED_MORE);
        byte[] httpRest = "st: api.ad.xiaomi.com:80\r\n\r\n".getBytes(
                java.nio.charset.Charset.forName("US-ASCII"));
        checkEq("http host found", fh.feed(httpRest, 0, httpRest.length),
                FirstFlight.HOST);
        checkEq("http host value port stripped", fh.host, "api.ad.xiaomi.com");
        FirstFlight fh2 = new FirstFlight(80);
        byte[] notHttp = new byte[]{0x16, 0x03, 0x01, 0x00, 0x00};
        checkEq("80 not http", fh2.feed(notHttp, 0, notHttp.length),
                FirstFlight.NO_HOST);

        // --- FirstFlight: DNS over TCP ---
        byte[] dnsQ = buildQuery("cupid.iqiyi.com", DnsPacket.TYPE_A);
        byte[] framed = new byte[2 + dnsQ.length];
        IpPacket.writeU16(framed, 0, dnsQ.length);
        System.arraycopy(dnsQ, 0, framed, 2, dnsQ.length);
        FirstFlight fd = new FirstFlight(53);
        checkEq("dns tcp need more", fd.feed(framed, 0, 5), FirstFlight.NEED_MORE);
        checkEq("dns tcp host", fd.feed(framed, 5, framed.length - 5),
                FirstFlight.HOST);
        checkEq("dns tcp host value", fd.host, "cupid.iqiyi.com");
        check("dns tcp query kept", fd.dnsQuery != null, true);

        // --- IpPacket build/parse + checksums ---
        byte[] tcpPkt = clientTcp("1.2.3.4", 40000, 443, 1000, 0,
                IpPacket.TCP_SYN, null);
        IpPacket.Header th = IpPacket.parse(tcpPkt, tcpPkt.length);
        check("parse v4 tcp", th != null && th.protocol == IpPacket.PROTO_TCP, true);
        checkEq("v4 header checksum valid", IpPacket.checksum(tcpPkt, 0, 20), 0);
        check("tcp checksum valid", IpPacket.verifyTransportChecksum(tcpPkt, th), true);
        IpPacket.TcpSegment tseg = IpPacket.parseTcp(tcpPkt, th);
        checkEq("tcp mss option parsed", tseg.mss, 1460);
        checkEq("tcp seq parsed", tseg.seq, 1000L);
        byte[] v6src = new byte[16]; v6src[0] = (byte) 0xfd; v6src[15] = 2;
        byte[] v6dst = new byte[16]; v6dst[0] = 0x20; v6dst[15] = 1;
        byte[] udp6 = IpPacket.buildUdpDatagram(6, v6src, v6dst, 53000, 53,
                dnsQ, 0, dnsQ.length);
        byte[] pkt6 = IpPacket.build(6, v6src, v6dst, IpPacket.PROTO_UDP, udp6);
        IpPacket.Header h6 = IpPacket.parse(pkt6, pkt6.length);
        check("parse v6 udp", h6 != null && h6.version == 6, true);
        check("udp6 checksum valid", IpPacket.verifyTransportChecksum(pkt6, h6), true);
        byte[] frag = tcpPkt.clone();
        IpPacket.writeU16(frag, 6, 0x2000);           // MF flag
        check("ipv4 fragment dropped", IpPacket.parse(frag, frag.length) == null, true);
        byte[] ext6 = pkt6.clone();
        ext6[6] = 0;                                   // hop-by-hop ext header
        check("ipv6 ext header dropped", IpPacket.parse(ext6, ext6.length) == null, true);
        check("httpdns ip tencent", FullTunnel.isHttpDnsIp(ip4("119.29.29.29")), true);
        check("httpdns ip alibaba", FullTunnel.isHttpDnsIp(ip4("223.5.5.5")), true);
        check("httpdns ip normal no", FullTunnel.isHttpDnsIp(ip4("1.2.3.4")), false);

        // --- FullTunnel integration (fake TUN + loopback servers) ---
        try {
            runFullTunnelTests(full);
        } catch (Exception e) {
            failed++;
            System.out.println("FAIL: full tunnel tests threw " + e);
            e.printStackTrace();
        }

        // Auto-start policy (v3.1): boot actions + decision table.
        check("boot completed", AutoStartPolicy.isBootAction(
                "android.intent.action.BOOT_COMPLETED"), true);
        check("quickboot", AutoStartPolicy.isBootAction(
                "android.intent.action.QUICKBOOT_POWERON"), true);
        check("package replaced", AutoStartPolicy.isBootAction(
                "android.intent.action.MY_PACKAGE_REPLACED"), true);
        check("user unlocked", AutoStartPolicy.isBootAction(
                "android.intent.action.USER_UNLOCKED"), true);
        check("time set wake", AutoStartPolicy.isBootAction(
                "android.intent.action.TIME_SET"), true);
        check("user present wake", AutoStartPolicy.isBootAction(
                "android.intent.action.USER_PRESENT"), true);
        check("power connected wake", AutoStartPolicy.isBootAction(
                "android.intent.action.ACTION_POWER_CONNECTED"), true);
        check("dreaming stopped wake", AutoStartPolicy.isBootAction(
                "android.intent.action.DREAMING_STOPPED"), true);
        check("random action", AutoStartPolicy.isBootAction(
                "android.intent.action.SEND"), false);
        checkEq("retry delay 1", AutoStartPolicy.retryDelayMs(1), 30000L);
        checkEq("retry delay 4", AutoStartPolicy.retryDelayMs(4), 900000L);
        checkEq("retry exhausted", AutoStartPolicy.retryDelayMs(5), -1L);
        check("timezone changed", AutoStartPolicy.isBootAction(
                "android.intent.action.TIMEZONE_CHANGED"), true);
        check("locale changed", AutoStartPolicy.isBootAction(
                "android.intent.action.LOCALE_CHANGED"), true);
        checkEq("watchdog every minute",
                AutoStartPolicy.WATCHDOG_INTERVAL_MS, 30000L);
        checkEq("watchdog backup job 15m",
                AutoStartPolicy.WATCHDOG_JOB_INTERVAL_MS, 900000L);
        check("null action", AutoStartPolicy.isBootAction(null), false);
        check("auto: left on + switch on + permission",
                AutoStartPolicy.shouldAutoStart(true, true, true, false), true);
        check("auto: manually stopped",
                AutoStartPolicy.shouldAutoStart(false, true, true, false), false);
        check("auto: switch off",
                AutoStartPolicy.shouldAutoStart(true, false, true, false), false);
        check("auto: no vpn permission",
                AutoStartPolicy.shouldAutoStart(true, true, false, false), false);
        check("auto: already running",
                AutoStartPolicy.shouldAutoStart(true, true, true, true), false);

        // Guardian (v3.7): throttle, action recognition, and the
        // enabled-services list parsing used for 守卫：已开/未开.
        check("guardian action connected",
                AutoStartPolicy.isGuardianAction(
                        AutoStartPolicy.GUARDIAN_ACTION_CONNECTED), true);
        check("guardian action wake",
                AutoStartPolicy.isGuardianAction(
                        AutoStartPolicy.GUARDIAN_ACTION_WAKE), true);
        check("guardian action event",
                AutoStartPolicy.isGuardianAction(
                        AutoStartPolicy.GUARDIAN_ACTION_EVENT), true);
        check("guardian action boot is not guardian",
                AutoStartPolicy.isGuardianAction(
                        "android.intent.action.BOOT_COMPLETED"), false);
        check("guardian action null",
                AutoStartPolicy.isGuardianAction(null), false);
        checkEq("guardian throttle 10s",
                AutoStartPolicy.GUARDIAN_MIN_INTERVAL_MS, 10000L);
        check("guardian: first check due",
                AutoStartPolicy.guardianShouldCheck(5000, 0, false), true);
        check("guardian: inside throttle window",
                AutoStartPolicy.guardianShouldCheck(
                        100000, 95000, false), false);
        check("guardian: exactly at interval",
                AutoStartPolicy.guardianShouldCheck(
                        105000, 95000, false), true);
        check("guardian: after interval",
                AutoStartPolicy.guardianShouldCheck(
                        200000, 95000, false), true);
        check("guardian: running needs no check",
                AutoStartPolicy.guardianShouldCheck(
                        200000, 0, true), false);
        check("guardian: running inside window",
                AutoStartPolicy.guardianShouldCheck(
                        100000, 95000, true), false);
        check("guardian: clock went backwards counts as due",
                AutoStartPolicy.guardianShouldCheck(
                        1000, 95000, false), true);
        String gp = "com.liu.tvadblock";
        String gc = "com.liu.tvadblock.GuardianService";
        check("guardian listed full form",
                AutoStartPolicy.isGuardianListed(
                        gp + "/" + gc, gp, gc), true);
        check("guardian listed short form",
                AutoStartPolicy.isGuardianListed(
                        gp + "/.GuardianService", gp, gc), true);
        check("guardian listed among others",
                AutoStartPolicy.isGuardianListed(
                        "com.example.a/com.example.a.Svc:" + gp
                                + "/.GuardianService"
                                + ":com.example.b/.Other",
                        gp, gc), true);
        check("guardian not listed",
                AutoStartPolicy.isGuardianListed(
                        "com.example.a/com.example.a.Svc", gp, gc),
                false);
        check("guardian other class same package not listed",
                AutoStartPolicy.isGuardianListed(
                        gp + "/.MainActivity", gp, gc), false);
        check("guardian listed null setting",
                AutoStartPolicy.isGuardianListed(null, gp, gc), false);
        check("guardian listed empty setting",
                AutoStartPolicy.isGuardianListed("", gp, gc), false);

        // Revival listener (v3.8): action recognition, throttle,
        // and the enabled_notification_listeners parsing used
        // for 复活：已开/未开. The listener itself only calls
        // ensureProtection, whose manual-stop gate is the
        // shouldAutoStart / watchdogShouldRearm table below.
        check("revival action connected",
                AutoStartPolicy.isRevivalAction(
                        AutoStartPolicy.REVIVAL_ACTION_CONNECTED), true);
        check("revival action notification",
                AutoStartPolicy.isRevivalAction(
                        AutoStartPolicy.REVIVAL_ACTION_NOTIFICATION), true);
        check("revival action guardian is not revival",
                AutoStartPolicy.isRevivalAction(
                        AutoStartPolicy.GUARDIAN_ACTION_CONNECTED), false);
        check("revival action boot is not revival",
                AutoStartPolicy.isRevivalAction(
                        "android.intent.action.BOOT_COMPLETED"), false);
        check("revival action null",
                AutoStartPolicy.isRevivalAction(null), false);
        // Sync revival (v3.9): the no-settings-page layer for
        // TVs that hide the notification-access UI.
        check("sync revival action recognised",
                AutoStartPolicy.isSyncRevivalAction(
                        AutoStartPolicy.REVIVAL_ACTION_SYNC), true);
        check("sync revival is a revival action",
                AutoStartPolicy.isRevivalAction(
                        AutoStartPolicy.REVIVAL_ACTION_SYNC), true);
        check("connected is not sync revival",
                AutoStartPolicy.isSyncRevivalAction(
                        AutoStartPolicy.REVIVAL_ACTION_CONNECTED),
                false);
        check("sync revival null",
                AutoStartPolicy.isSyncRevivalAction(null), false);
        checkEq("revival throttle 30s",
                AutoStartPolicy.REVIVAL_MIN_INTERVAL_MS, 30000L);
        check("revival: first cue due",
                AutoStartPolicy.revivalShouldCheck(5000, 0, false), true);
        check("revival: inside throttle window",
                AutoStartPolicy.revivalShouldCheck(
                        100000, 95000, false), false);
        check("revival: exactly at interval",
                AutoStartPolicy.revivalShouldCheck(
                        125000, 95000, false), true);
        check("revival: after interval",
                AutoStartPolicy.revivalShouldCheck(
                        200000, 95000, false), true);
        check("revival: running needs no check",
                AutoStartPolicy.revivalShouldCheck(
                        200000, 0, true), false);
        check("revival: clock went backwards counts as due",
                AutoStartPolicy.revivalShouldCheck(
                        1000, 95000, false), true);
        String rp = "com.liu.tvadblock";
        String rc = "com.liu.tvadblock.RevivalListenerService";
        check("revival listed full form",
                AutoStartPolicy.isRevivalListed(
                        rp + "/" + rc, rp, rc), true);
        check("revival listed short form",
                AutoStartPolicy.isRevivalListed(
                        rp + "/.RevivalListenerService", rp, rc), true);
        check("revival listed among others",
                AutoStartPolicy.isRevivalListed(
                        "com.example.a/com.example.a.Svc:" + rp
                                + "/.RevivalListenerService"
                                + ":com.example.b/.Other",
                        rp, rc), true);
        check("revival not listed",
                AutoStartPolicy.isRevivalListed(
                        "com.example.a/com.example.a.Svc", rp, rc),
                false);
        check("revival guardian same package not listed as revival",
                AutoStartPolicy.isRevivalListed(
                        rp + "/.GuardianService", rp, rc), false);
        check("revival listed null setting",
                AutoStartPolicy.isRevivalListed(null, rp, rc), false);
        check("revival listed empty setting",
                AutoStartPolicy.isRevivalListed("", rp, rc), false);
        check("component listed spaces tolerated",
                AutoStartPolicy.isComponentListed(
                        " com.example.a/.Svc : " + rp
                                + "/.RevivalListenerService ",
                        rp, rc), true);

        // Watchdog chain decisions (v3.8): re-arm gate, periodic
        // dedupe, and the chain job's unconditional next link
        // (getAllPendingJobs includes the executing job, which
        // used to end the chain after one run).
        check("rearm: left on + switch on",
                AutoStartPolicy.watchdogShouldRearm(true, true), true);
        check("rearm: manually stopped",
                AutoStartPolicy.watchdogShouldRearm(false, true), false);
        check("rearm: switch off",
                AutoStartPolicy.watchdogShouldRearm(true, false), false);
        check("rearm: both off",
                AutoStartPolicy.watchdogShouldRearm(false, false), false);
        check("periodic job: schedule when absent",
                AutoStartPolicy.periodicJobShouldSchedule(false), true);
        check("periodic job: dedupe when pending",
                AutoStartPolicy.periodicJobShouldSchedule(true), false);
        check("chain job: schedule when absent",
                AutoStartPolicy.chainJobShouldSchedule(false, false), true);
        check("chain job: external caller dedupes",
                AutoStartPolicy.chainJobShouldSchedule(false, true), false);
        check("chain job: finishing job forces next link",
                AutoStartPolicy.chainJobShouldSchedule(true, true), true);
        check("chain job: forced even when absent",
                AutoStartPolicy.chainJobShouldSchedule(true, false), true);

        // Tunnel liveness (v3.8): the running flag alone must
        // not count as intercepting.
        check("tunnel alive: full mode all up",
                AutoStartPolicy.tunnelLooksAlive(
                        true, true, true, true, true), true);
        check("tunnel alive: dns mode no engine needed",
                AutoStartPolicy.tunnelLooksAlive(
                        true, true, true, false, false), true);
        check("tunnel zombie: flag only",
                AutoStartPolicy.tunnelLooksAlive(
                        true, false, false, true, false), false);
        check("tunnel zombie: tun fd closed",
                AutoStartPolicy.tunnelLooksAlive(
                        true, false, true, true, true), false);
        check("tunnel zombie: reader dead",
                AutoStartPolicy.tunnelLooksAlive(
                        true, true, false, true, true), false);
        check("tunnel zombie: engine dead in full mode",
                AutoStartPolicy.tunnelLooksAlive(
                        true, true, true, true, false), false);
        check("tunnel not running flag",
                AutoStartPolicy.tunnelLooksAlive(
                        false, true, true, true, true), false);

        // Check-should-restore: manual stop / switch off never
        // restores (revival and guardian included); a zombie
        // tunnel does.
        check("restore: down and left on",
                AutoStartPolicy.checkShouldRestore(
                        true, true, false, false), true);
        check("restore: zombie tunnel",
                AutoStartPolicy.checkShouldRestore(
                        true, true, true, false), true);
        check("restore: healthy tunnel left alone",
                AutoStartPolicy.checkShouldRestore(
                        true, true, true, true), false);
        check("restore: manually stopped never",
                AutoStartPolicy.checkShouldRestore(
                        false, true, false, false), false);
        check("restore: manually stopped zombie never",
                AutoStartPolicy.checkShouldRestore(
                        false, true, true, false), false);
        check("restore: switch off never",
                AutoStartPolicy.checkShouldRestore(
                        true, false, false, false), false);

        System.out.println("standard=" + Blocklist.standardCount()
                + " strong=" + Blocklist.strongCount()
                + " whitelist=" + Blocklist.whitelistCount());
        System.out.println("categories: tv=" + Blocklist.tvSystemCount()
                + " tencent=" + Blocklist.tencentCount()
                + " iqiyi=" + Blocklist.iqiyiCount()
                + " youku=" + Blocklist.youkuCount()
                + " mango=" + Blocklist.mangoCount()
                + " bilibili=" + Blocklist.bilibiliCount()
                + " sdk=" + Blocklist.sdkCount()
                + " privateDns=" + Blocklist.privateDnsCount()
                + " strongExtra=" + Blocklist.strongExtraCount());
        System.out.println("passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }

    private static void runFullTunnelTests(final int full) throws Exception {
        final int echoPort = 18080;   // fake transport echoes

        final Capture capture = new Capture();
        final java.util.List<String> hostEvents =
                java.util.Collections.synchronizedList(new java.util.ArrayList<String>());
        final java.util.concurrent.atomic.AtomicInteger ipBlocked =
                new java.util.concurrent.atomic.AtomicInteger();
        final java.util.concurrent.atomic.AtomicInteger udpDropped =
                new java.util.concurrent.atomic.AtomicInteger();

        FullTunnel engine = new FullTunnel(capture,
                new FullTunnel.Protector() {
                    @Override public boolean protect(java.net.Socket s) { return true; }
                    @Override public boolean protect(java.net.DatagramSocket s) { return true; }
                },
                new FullTunnel.DnsHandler() {
                    @Override public byte[] processDns(byte[] dns) {
                        return DnsPacket.buildBlockedResponse(dns, dns.length);
                    }
                },
                new FullTunnel.HostDecider() {
                    @Override public boolean isBlocked(String host) {
                        return Blocklist.isBlocked(host, full);
                    }
                    @Override public String blockedHostForIp(byte[] addr) {
                        return addr != null && addr.length == 4
                                && (addr[0] & 0xFF) == 5
                                && (addr[1] & 0xFF) == 6
                                && (addr[2] & 0xFF) == 7
                                && (addr[3] & 0xFF) == 8
                                ? "learned-ad.example.com" : null;
                    }
                },
                new FullTunnel.Listener() {
                    @Override public void onHost(String host, boolean blocked) {
                        hostEvents.add(host + "=" + blocked);
                    }
                    @Override public void onIpBlocked(String ip) {
                        ipBlocked.incrementAndGet();
                    }
                    @Override public void onUdpDropped() {
                        udpDropped.incrementAndGet();
                    }
                    @Override public void onFailure() {}
                }, null, FAKE_FACTORY);
        engine.start();
        try {
            // 1) Allowed TCP flow: SYN/SYN-ACK, data echo, FIN both ways.
            final int p1 = 41001;
            engine.handlePacket(clientTcp("127.0.0.1", p1, echoPort, 1000, 0,
                    IpPacket.TCP_SYN, null));
            check("engine synack", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p1,
                            IpPacket.TCP_SYN | IpPacket.TCP_ACK) != null;
                }
            }, 3000), true);
            IpPacket.TcpSegment synAck = capture.findTcp(p1,
                    IpPacket.TCP_SYN | IpPacket.TCP_ACK);
            long ourIsn = synAck.seq;
            checkEq("synack acks client isn+1", synAck.ack, 1001L);
            engine.handlePacket(clientTcp("127.0.0.1", p1, echoPort, 1001,
                    ourIsn + 1, IpPacket.TCP_ACK, null));
            byte[] helloBytes = "hello".getBytes(
                    java.nio.charset.Charset.forName("US-ASCII"));
            engine.handlePacket(clientTcp("127.0.0.1", p1, echoPort, 1001,
                    ourIsn + 1, IpPacket.TCP_PSH | IpPacket.TCP_ACK, helloBytes));
            check("engine echoes data", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.tcpData(p1).contains("hello");
                }
            }, 3000), true);
            // Retransmitted duplicate must not duplicate echo.
            engine.handlePacket(clientTcp("127.0.0.1", p1, echoPort, 1001,
                    ourIsn + 1, IpPacket.TCP_PSH | IpPacket.TCP_ACK, helloBytes));
            Thread.sleep(300);
            checkEq("duplicate data not re-echoed", capture.tcpData(p1), "hello");
            engine.handlePacket(clientTcp("127.0.0.1", p1, echoPort, 1006,
                    ourIsn + 6, IpPacket.TCP_FIN | IpPacket.TCP_ACK, null));
            check("engine fin after half-close", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p1, IpPacket.TCP_FIN) != null;
                }
            }, 3000), true);

            // 2) Out-of-order client data delivered in order.
            final int p2 = 41002;
            engine.handlePacket(clientTcp("127.0.0.1", p2, echoPort, 2000, 0,
                    IpPacket.TCP_SYN, null));
            check("ooo synack", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p2,
                            IpPacket.TCP_SYN | IpPacket.TCP_ACK) != null;
                }
            }, 3000), true);
            long isn2 = capture.findTcp(p2,
                    IpPacket.TCP_SYN | IpPacket.TCP_ACK).seq;
            engine.handlePacket(clientTcp("127.0.0.1", p2, echoPort, 2006,
                    isn2 + 1, IpPacket.TCP_PSH | IpPacket.TCP_ACK,
                    "world".getBytes(java.nio.charset.Charset.forName("US-ASCII"))));
            Thread.sleep(200);
            engine.handlePacket(clientTcp("127.0.0.1", p2, echoPort, 2001,
                    isn2 + 1, IpPacket.TCP_PSH | IpPacket.TCP_ACK,
                    "hello".getBytes(java.nio.charset.Charset.forName("US-ASCII"))));
            check("ooo reassembled in order", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.tcpData(p2).contains("helloworld");
                }
            }, 3000), true);

            // 3) Blocked SNI reset before connecting.
            final int p3 = 41003;
            engine.handlePacket(clientTcp("1.2.3.4", p3, 443, 3000, 0,
                    IpPacket.TCP_SYN, null));
            check("sni synack", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p3,
                            IpPacket.TCP_SYN | IpPacket.TCP_ACK) != null;
                }
            }, 3000), true);
            long isn3 = capture.findTcp(p3,
                    IpPacket.TCP_SYN | IpPacket.TCP_ACK).seq;
            byte[] adHello = buildClientHello("t7z.cupid.ptqy.gitv.tv", true);
            // Fragmented across two segments.
            int cut = adHello.length / 2;
            engine.handlePacket(clientTcp("1.2.3.4", p3, 443, 3001, isn3 + 1,
                    IpPacket.TCP_PSH | IpPacket.TCP_ACK,
                    IpPacket.slice(adHello, 0, cut)));
            Thread.sleep(200);
            check("no rst before sni complete",
                    capture.findTcp(p3, IpPacket.TCP_RST) == null, true);
            engine.handlePacket(clientTcp("1.2.3.4", p3, 443, 3001 + cut, isn3 + 1,
                    IpPacket.TCP_PSH | IpPacket.TCP_ACK,
                    IpPacket.slice(adHello, cut, adHello.length - cut)));
            check("blocked sni rst", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p3, IpPacket.TCP_RST) != null;
                }
            }, 3000), true);
            check("blocked sni event", hostEvents.contains(
                    "t7z.cupid.ptqy.gitv.tv=true"), true);

            // 3b) Allowed SNI forwarded (fake echo returns the hello).
            final int p10 = 41010;
            engine.handlePacket(clientTcp("1.2.3.4", p10, 443, 7000, 0,
                    IpPacket.TCP_SYN, null));
            check("allowed sni synack", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p10,
                            IpPacket.TCP_SYN | IpPacket.TCP_ACK) != null;
                }
            }, 3000), true);
            long isn10 = capture.findTcp(p10,
                    IpPacket.TCP_SYN | IpPacket.TCP_ACK).seq;
            byte[] okHello = buildClientHello("www.iqiyi.com", true);
            engine.handlePacket(clientTcp("1.2.3.4", p10, 443, 7001, isn10 + 1,
                    IpPacket.TCP_PSH | IpPacket.TCP_ACK, okHello));
            check("allowed sni forwarded", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.tcpData(p10).length() >= okHello.length;
                }
            }, 3000), true);
            check("allowed sni no rst",
                    capture.findTcp(p10, IpPacket.TCP_RST) == null, true);
            check("allowed sni event", hostEvents.contains(
                    "www.iqiyi.com=false"), true);

            // 4) Blocked HTTP Host reset.
            final int p4 = 41004;
            engine.handlePacket(clientTcp("1.2.3.4", p4, 80, 4000, 0,
                    IpPacket.TCP_SYN, null));
            check("http synack", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p4,
                            IpPacket.TCP_SYN | IpPacket.TCP_ACK) != null;
                }
            }, 3000), true);
            long isn4 = capture.findTcp(p4,
                    IpPacket.TCP_SYN | IpPacket.TCP_ACK).seq;
            byte[] httpReq = ("GET / HTTP/1.1\r\nHost: api.ad.xiaomi.com\r\n\r\n")
                    .getBytes(java.nio.charset.Charset.forName("US-ASCII"));
            engine.handlePacket(clientTcp("1.2.3.4", p4, 80, 4001, isn4 + 1,
                    IpPacket.TCP_PSH | IpPacket.TCP_ACK, httpReq));
            check("blocked http host rst", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p4, IpPacket.TCP_RST) != null;
                }
            }, 3000), true);

            // 5) HTTPDNS IP reset on SYN.
            final int p5 = 41005;
            engine.handlePacket(clientTcp("119.29.29.29", p5, 443, 5000, 0,
                    IpPacket.TCP_SYN, null));
            check("httpdns ip rst", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p5, IpPacket.TCP_RST) != null;
                }
            }, 3000), true);
            check("httpdns ip counted", ipBlocked.get() >= 1, true);

            // 6) DNS over TCP blocked: sinkhole answer + FIN, no connect.
            final int p6 = 41006;
            engine.handlePacket(clientTcp("8.8.8.8", p6, 53, 6000, 0,
                    IpPacket.TCP_SYN, null));
            check("dns tcp synack", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p6,
                            IpPacket.TCP_SYN | IpPacket.TCP_ACK) != null;
                }
            }, 3000), true);
            long isn6 = capture.findTcp(p6,
                    IpPacket.TCP_SYN | IpPacket.TCP_ACK).seq;
            byte[] q = buildQuery("cupid.iqiyi.com", DnsPacket.TYPE_A);
            byte[] framedQ = new byte[2 + q.length];
            IpPacket.writeU16(framedQ, 0, q.length);
            System.arraycopy(q, 0, framedQ, 2, q.length);
            engine.handlePacket(clientTcp("8.8.8.8", p6, 53, 6001, isn6 + 1,
                    IpPacket.TCP_PSH | IpPacket.TCP_ACK, framedQ));
            check("dns tcp sinkhole answer", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.tcpData(p6).length() > 2
                            && capture.findTcp(p6, IpPacket.TCP_FIN) != null;
                }
            }, 3000), true);

            // 7) UDP DNS intercepted and answered.
            final int p7 = 41007;
            engine.handlePacket(clientUdp("8.8.8.8", p7, 53, q));
            check("udp dns answered", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findUdpData(p7) != null;
                }
            }, 3000), true);

            // 8) Other UDP dropped (QUIC/HCDN), counted.
            int droppedBefore = udpDropped.get();
            engine.handlePacket(clientUdp("1.2.3.4", 41008, 443,
                    new byte[]{1, 2, 3}));
            check("udp quic dropped counted", waitFor(new Condition() {
                @Override public boolean ok() {
                    return udpDropped.get() > droppedBefore;
                }
            }, 3000), true);
            // 8b) Blocked SNI on a non-standard port still reset.
            final int p11 = 41011;
            engine.handlePacket(clientTcp("1.2.3.4", p11, 8443, 11000, 0,
                    IpPacket.TCP_SYN, null));
            check("8443 synack", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p11,
                            IpPacket.TCP_SYN | IpPacket.TCP_ACK) != null;
                }
            }, 3000), true);
            long isn11 = capture.findTcp(p11,
                    IpPacket.TCP_SYN | IpPacket.TCP_ACK).seq;
            engine.handlePacket(clientTcp("1.2.3.4", p11, 8443, 11001,
                    isn11 + 1, IpPacket.TCP_PSH | IpPacket.TCP_ACK, adHello));
            check("8443 blocked sni rst", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p11, IpPacket.TCP_RST) != null;
                }
            }, 3000), true);

            // 8c) DNS-over-TLS port reset on SYN.
            final int p12 = 41012;
            engine.handlePacket(clientTcp("8.8.8.8", p12, 853, 12000, 0,
                    IpPacket.TCP_SYN, null));
            check("dot rst", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p12, IpPacket.TCP_RST) != null;
                }
            }, 3000), true);

            // 8d) Known blocked-host address reset on SYN (no SNI).
            final int p13 = 41013;
            engine.handlePacket(clientTcp("5.6.7.8", p13, 443, 13000, 0,
                    IpPacket.TCP_SYN, null));
            check("learned ip rst", waitFor(new Condition() {
                @Override public boolean ok() {
                    return capture.findTcp(p13, IpPacket.TCP_RST) != null;
                }
            }, 3000), true);
            check("learned ip event", hostEvents.contains(
                    "learned-ad.example.com=true"), true);
        } finally {
            engine.stop();
        }

        // 9) UDP NAT relay for an allowed port (NTP in production),
        //    via the fake echo transport.
        final int udpEchoPort = 18081;

        final Capture capture2 = new Capture();
        java.util.Set<Integer> allowed = new java.util.HashSet<>();
        allowed.add(53);
        allowed.add(udpEchoPort);
        FullTunnel engine2 = new FullTunnel(capture2,
                new FullTunnel.Protector() {
                    @Override public boolean protect(java.net.Socket s) { return true; }
                    @Override public boolean protect(java.net.DatagramSocket s) { return true; }
                },
                new FullTunnel.DnsHandler() {
                    @Override public byte[] processDns(byte[] dns) { return null; }
                },
                new FullTunnel.HostDecider() {
                    @Override public boolean isBlocked(String host) { return false; }
                    @Override public String blockedHostForIp(byte[] addr) {
                        return null;
                    }
                },
                new FullTunnel.Listener() {
                    @Override public void onHost(String h, boolean b) {}
                    @Override public void onIpBlocked(String ip) {}
                    @Override public void onUdpDropped() {}
                    @Override public void onFailure() {}
                },
                allowed, FAKE_FACTORY);
        engine2.start();
        try {
            final int p9 = 41009;
            engine2.handlePacket(clientUdp("127.0.0.1", p9, udpEchoPort,
                    "ntp-test".getBytes(
                            java.nio.charset.Charset.forName("US-ASCII"))));
            check("udp nat relay", waitFor(new Condition() {
                @Override public boolean ok() {
                    byte[] data = capture2.findUdpData(p9);
                    return data != null && "ntp-test".equals(new String(data,
                            java.nio.charset.Charset.forName("US-ASCII")));
                }
            }, 3000), true);
        } finally {
            engine2.stop();
        }
    }

}
