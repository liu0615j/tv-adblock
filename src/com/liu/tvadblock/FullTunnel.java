package com.liu.tvadblock;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * User-space full-tunnel forwarder for "全拦强力" mode.
 *
 * The VPN routes ALL traffic here. TCP connections are terminated
 * locally (this class speaks TCP to the app on the TV) and proxied
 * through real sockets to the destination, so the first flight can
 * be inspected: TLS SNI and HTTP Host on any port (sniffed from
 * the first bytes, so moving to 8443/8080 does not dodge it) and
 * DNS-over-TCP (53) host names are matched against the blocklist
 * and ad connections are reset before any ad data flows — even
 * when the app resolved the address through HTTPDNS/DoH or a
 * hard-coded IP. Known public HTTPDNS/DoH endpoints and
 * DNS-over-TLS (853) are reset to force apps back
 * to system DNS. UDP is only forwarded for DNS (53, intercepted and
 * filtered) and NTP (123); everything else (QUIC, HCDN/P2P) is
 * dropped so apps fall back to TCP where they can be inspected.
 *
 * Pure Java (java.net / java.nio only): the Android service supplies
 * socket protection, TUN writing, DNS filtering and block decisions
 * through the interfaces below, which also lets desktop tests drive
 * the engine with a fake TUN and loopback servers.
 *
 * Concurrency: all connection state is mutated only on the selector
 * thread. TUN packets are queued to it; DNS lookups run on a worker
 * pool. A failure in one connection closes only that connection.
 */
public final class FullTunnel {

    public interface TunWriter {
        void write(byte[] packet);
    }

    public interface Protector {
        boolean protect(Socket socket);
        boolean protect(DatagramSocket socket);
    }

    /** Returns the DNS response bytes, or null to drop the query. */
    public interface DnsHandler {
        byte[] processDns(byte[] dns);
    }

    public interface HostDecider {
        boolean isBlocked(String host);
        /**
         * Host this address is known to belong to when that host is
         * blocked and no allowed host shares the address; null to
         * let the connection proceed to SNI/Host inspection. Catches
         * no-SNI connections to an address learned from DNS after
         * the user reported an ad from that host.
         */
        String blockedHostForIp(byte[] addr);
    }

    public interface Listener {
        void onHost(String host, boolean blocked);
        void onIpBlocked(String ip);
        void onUdpDropped();
        /** Engine thread died unexpectedly; caller must tear the
         *  tunnel down so the TV is not left routed into a dead
         *  forwarder. Not called on a normal stop(). */
        void onFailure();
    }

    /**
     * Outbound transport abstraction. Production uses real
     * SocketChannel/DatagramChannel; desktop tests inject in-memory
     * fakes (register() returns null and the engine polls them), so
     * the TCP state machine is exercised without real sockets.
     */
    public interface TcpTransport {
        Socket socket();
        boolean connect(InetSocketAddress addr) throws IOException;
        boolean finishConnect() throws IOException;
        int read(ByteBuffer buf) throws IOException;
        int write(ByteBuffer buf) throws IOException;
        void shutdownOutput();
        void close();
        SelectionKey register(Selector sel, int ops, Object att) throws IOException;
    }

    public interface UdpTransport {
        DatagramSocket socket();
        void connect(InetSocketAddress addr) throws IOException;
        int read(ByteBuffer buf) throws IOException;
        int write(ByteBuffer buf) throws IOException;
        void close();
        SelectionKey register(Selector sel, int ops, Object att) throws IOException;
    }

    public interface TransportFactory {
        TcpTransport openTcp() throws IOException;
        UdpTransport openUdp() throws IOException;
    }

    private static final TransportFactory REAL_TRANSPORTS = new TransportFactory() {
        @Override public TcpTransport openTcp() throws IOException {
            final SocketChannel channel = SocketChannel.open();
            channel.configureBlocking(false);
            return new TcpTransport() {
                @Override public Socket socket() { return channel.socket(); }
                @Override public boolean connect(InetSocketAddress a) throws IOException {
                    return channel.connect(a);
                }
                @Override public boolean finishConnect() throws IOException {
                    return channel.finishConnect();
                }
                @Override public int read(ByteBuffer b) throws IOException {
                    return channel.read(b);
                }
                @Override public int write(ByteBuffer b) throws IOException {
                    return channel.write(b);
                }
                @Override public void shutdownOutput() {
                    try { channel.socket().shutdownOutput(); }
                    catch (IOException ignored) {}
                }
                @Override public void close() {
                    try { channel.close(); } catch (IOException ignored) {}
                }
                @Override public SelectionKey register(Selector sel, int ops,
                                                       Object att) throws IOException {
                    return channel.register(sel, ops, att);
                }
            };
        }
        @Override public UdpTransport openUdp() throws IOException {
            final DatagramChannel channel = DatagramChannel.open();
            channel.configureBlocking(false);
            return new UdpTransport() {
                @Override public DatagramSocket socket() { return channel.socket(); }
                @Override public void connect(InetSocketAddress a) throws IOException {
                    channel.connect(a);
                }
                @Override public int read(ByteBuffer b) throws IOException {
                    return channel.read(b);
                }
                @Override public int write(ByteBuffer b) throws IOException {
                    return channel.write(b);
                }
                @Override public void close() {
                    try { channel.close(); } catch (IOException ignored) {}
                }
                @Override public SelectionKey register(Selector sel, int ops,
                                                       Object att) throws IOException {
                    return channel.register(sel, ops, att);
                }
            };
        }
    };

    private static final int MSS_CAP = 1300;          // MTU 1400 headroom
    private static final int MAX_TO_SERVER = 256 * 1024;
    private static final int MAX_TO_CLIENT = 512 * 1024;
    private static final long INSPECT_TIMEOUT_MS = 1500;
    private static final long CONNECT_TIMEOUT_MS = 10000;
    private static final long TCP_IDLE_MS = 30 * 60 * 1000L;
    private static final long UDP_IDLE_MS = 120 * 1000L;

    /** Public HTTPDNS/DoH endpoints reset on web ports (not 53,
     *  where DNS-over-TCP is inspected and filtered instead). */
    private static final String[] HTTPDNS_IPS = {
            "119.29.29.29", "119.28.28.28",   // Tencent HTTPDNS
            "223.5.5.5", "223.6.6.6",         // Alibaba HTTPDNS/DoH
            "180.76.76.76",                   // Baidu HTTPDNS
            "114.114.114.114",                // 114 HTTPDNS
            "8.8.8.8", "8.8.4.4",             // Google DoH
            "1.1.1.1", "1.0.0.1",             // Cloudflare DoH
            "9.9.9.9", "149.112.112.112",     // Quad9 DoH
            "94.140.14.14", "94.140.15.15",   // AdGuard DoH
    };

    public static boolean isHttpDnsIp(byte[] addr) {
        if (addr == null || addr.length != 4) return false;
        String s = IpPacket.addrToString(addr);
        for (String ip : HTTPDNS_IPS) {
            if (ip.equals(s)) return true;
        }
        return false;
    }

    private static boolean isVirtualAddr(byte[] addr) {
        String s = IpPacket.addrToString(addr);
        return s.equals("10.0.0.1") || s.equals("10.0.0.2")
                || s.equals("fd00:1:0:0:0:0:0:1")
                || s.equals("fd00:1:0:0:0:0:0:2");
    }

    private final TunWriter writer;
    private final Protector protector;
    private final DnsHandler dnsHandler;
    private final HostDecider decider;
    private final Listener listener;
    private final Set<Integer> allowedUdpPorts;
    private final TransportFactory transports;

    private final ConcurrentLinkedQueue<byte[]> packetQueue =
            new ConcurrentLinkedQueue<>();
    private final Map<String, TcpConn> tcpConns = new HashMap<>();
    private final Map<String, UdpNat> udpNats = new HashMap<>();
    private final Random random = new Random();

    private Selector selector;
    private Thread thread;
    private ExecutorService dnsWorkers;
    private volatile boolean running = false;

    public FullTunnel(TunWriter writer, Protector protector,
                      DnsHandler dnsHandler, HostDecider decider,
                      Listener listener) {
        this(writer, protector, dnsHandler, decider, listener, null);
    }

    /** Test overrides; nulls = production defaults (DNS+NTP, real sockets). */
    public FullTunnel(TunWriter writer, Protector protector,
               DnsHandler dnsHandler, HostDecider decider,
               Listener listener, Set<Integer> allowedUdpPorts) {
        this(writer, protector, dnsHandler, decider, listener,
                allowedUdpPorts, null);
    }

    public FullTunnel(TunWriter writer, Protector protector,
               DnsHandler dnsHandler, HostDecider decider,
               Listener listener, Set<Integer> allowedUdpPorts,
               TransportFactory transports) {
        this.writer = writer;
        this.protector = protector;
        this.dnsHandler = dnsHandler;
        this.decider = decider;
        this.listener = listener;
        if (allowedUdpPorts != null) {
            this.allowedUdpPorts = allowedUdpPorts;
        } else {
            this.allowedUdpPorts = new HashSet<>();
            this.allowedUdpPorts.add(53);
            this.allowedUdpPorts.add(123);
        }
        this.transports = transports != null ? transports : REAL_TRANSPORTS;
    }

    public synchronized void start() throws IOException {
        if (running) return;
        selector = Selector.open();
        dnsWorkers = Executors.newCachedThreadPool();
        running = true;
        thread = new Thread(new Runnable() {
            @Override public void run() { loop(); }
        }, "tvadblock-full");
        thread.setDaemon(true);
        thread.start();
    }

    public void stop() {
        running = false;
        Selector sel = selector;
        if (sel != null) sel.wakeup();
        ExecutorService pool = dnsWorkers;
        if (pool != null) pool.shutdownNow();
    }

    public boolean isRunning() { return running; }

    /** Called from the TUN reader thread; never blocks on network I/O. */
    public void handlePacket(final byte[] packet) {
        if (!running) return;
        try {
            IpPacket.Header h = IpPacket.parse(packet, packet.length);
            if (h == null) return;
            if (h.protocol == IpPacket.PROTO_UDP) {
                IpPacket.UdpDatagram d = IpPacket.parseUdp(packet, h);
                if (d == null) return;
                if (d.dstPort == 53) {
                    handleDnsUdp(packet, h, d);
                    return;
                }
            }
            packetQueue.add(packet);
            Selector sel = selector;
            if (sel != null) sel.wakeup();
        } catch (Exception ignored) {
            // One bad packet must never kill the tunnel.
        }
    }

    private void handleDnsUdp(final byte[] packet, final IpPacket.Header h,
                              final IpPacket.UdpDatagram d) {
        final byte[] dns = IpPacket.slice(packet, d.dataOffset, d.dataLength);
        ExecutorService pool = dnsWorkers;
        if (pool == null || pool.isShutdown()) return;
        pool.execute(new Runnable() {
            @Override public void run() {
                try {
                    byte[] response = dnsHandler.processDns(dns);
                    if (response == null || !running) return;
                    byte[] dg = IpPacket.buildUdpDatagram(
                            h.version, h.dst, h.src, d.dstPort, d.srcPort,
                            response, 0, response.length);
                    writer.write(IpPacket.build(
                            h.version, h.dst, h.src, IpPacket.PROTO_UDP, dg));
                } catch (Exception ignored) {
                }
            }
        });
    }

    // ------------------------------------------------------------------
    // Selector loop (owns all connection state)
    // ------------------------------------------------------------------
    private void loop() {
        try {
            while (running) {
                selector.select(200);
                byte[] packet;
                while ((packet = packetQueue.poll()) != null) {
                    try {
                        dispatch(packet);
                    } catch (Exception ignored) {
                        // Keep the tunnel alive whatever one flow does.
                    }
                }
                Iterator<SelectionKey> it = selector.selectedKeys().iterator();
                while (it.hasNext()) {
                    SelectionKey key = it.next();
                    it.remove();
                    try {
                        if (!key.isValid()) continue;
                        Object att = key.attachment();
                        if (att instanceof TcpConn) {
                            TcpConn c = (TcpConn) att;
                            if (key.isConnectable()) onConnectable(c);
                            if (key.isValid() && key.isReadable()) onServerReadable(c);
                            if (key.isValid() && key.isWritable()) flushToServer(c);
                        } else if (att instanceof UdpNat) {
                            if (key.isReadable()) onUdpReadable((UdpNat) att);
                        }
                    } catch (Exception e) {
                        Object att = key.attachment();
                        if (att instanceof TcpConn) {
                            TcpConn c = (TcpConn) att;
                            sendRst(c);
                            closeConn(c);
                        } else if (att instanceof UdpNat) {
                            closeNat((UdpNat) att);
                        }
                    }
                }
                // Poll transports without a selector key (test fakes).
                for (TcpConn c : new ArrayList<>(tcpConns.values())) {
                    try {
                        if (c.closed || c.transport == null || c.selKey != null) continue;
                        if (c.connecting) onConnectable(c);
                        if (!c.closed && c.connected && !c.serverEof) onServerReadable(c);
                        if (!c.closed && c.connected && c.toServerBytes > 0) flushToServer(c);
                    } catch (Exception ignored) {
                    }
                }
                for (UdpNat nat : new ArrayList<>(udpNats.values())) {
                    try {
                        if (nat.transport != null && nat.selKey == null) {
                            onUdpReadable(nat);
                        }
                    } catch (Exception ignored) {
                    }
                }
                try {
                    timers(System.currentTimeMillis());
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        } finally {
            boolean unexpected = running;
            running = false;
            closeAll();
            if (unexpected) {
                try { listener.onFailure(); } catch (Exception ignored) {}
            }
        }
    }

    private void closeAll() {
        for (TcpConn c : new ArrayList<>(tcpConns.values())) closeConn(c);
        for (UdpNat n : new ArrayList<>(udpNats.values())) closeNat(n);
        try {
            if (selector != null) selector.close();
        } catch (IOException ignored) {
        }
    }

    private void dispatch(byte[] packet) {
        IpPacket.Header h = IpPacket.parse(packet, packet.length);
        if (h == null) return;
        if (h.protocol == IpPacket.PROTO_TCP) {
            IpPacket.TcpSegment s = IpPacket.parseTcp(packet, h);
            if (s != null) onTcpPacket(packet, h, s);
        } else {
            IpPacket.UdpDatagram d = IpPacket.parseUdp(packet, h);
            if (d != null) onUdpPacket(packet, h, d);
        }
    }

    private static String keyOf(int version, byte[] src, int srcPort,
                                byte[] dst, int dstPort) {
        return version + "|" + IpPacket.addrToString(src) + "|" + srcPort
                + "|" + IpPacket.addrToString(dst) + "|" + dstPort;
    }

    // ------------------------------------------------------------------
    // TCP connection state
    // ------------------------------------------------------------------
    private static final class SentChunk {
        long seq;
        byte[] data;
        long lastSentMs;
        SentChunk(long seq, byte[] data, long now) {
            this.seq = seq;
            this.data = data;
            this.lastSentMs = now;
        }
    }

    private final class TcpConn {
        String key;
        int version;
        byte[] clientAddr;
        byte[] serverAddr;
        int clientPort;
        int serverPort;
        long clientIsn;
        long rcvNxt;
        int clientWindow;
        int clientMss;
        long ourIsn;
        long sndUna;
        long sndNxt;
        long synAckSentMs;
        int synAckRetries;
        long connectStartMs;
        long inspectDeadlineMs;
        long lastActivityMs;
        long lastAckProgressMs;
        long rtoMs = 1000;
        int lastAdvertisedWindow = 65535;

        TcpTransport transport;
        SelectionKey selKey;
        boolean connecting;
        boolean connected;
        boolean inspectionDone;
        boolean noServer;          // answered locally (DNS-over-TCP block)
        boolean clientFin;
        boolean serverEof;
        boolean finSent;
        boolean finAcked;
        boolean outputShutdown;
        boolean closed;
        FirstFlight inspector;

        final ArrayDeque<byte[]> toServer = new ArrayDeque<>();
        int toServerBytes;
        int toServerHeadOff;
        final ArrayDeque<byte[]> toClient = new ArrayDeque<>();
        int toClientBytes;
        int toClientHeadOff;
        final ArrayDeque<SentChunk> sentUnacked = new ArrayDeque<>();
        final TreeMap<Long, byte[]> reorder = new TreeMap<>();
        int reorderBytes;
        Long pendingFinSeq;
    }

    private void onTcpPacket(byte[] packet, IpPacket.Header h,
                             IpPacket.TcpSegment s) {
        String key = keyOf(h.version, h.src, s.srcPort, h.dst, s.dstPort);
        TcpConn c = tcpConns.get(key);
        boolean isSyn = (s.flags & IpPacket.TCP_SYN) != 0
                && (s.flags & IpPacket.TCP_ACK) == 0;
        if (c == null) {
            if (isSyn) {
                onSyn(key, h, s);
            } else if ((s.flags & IpPacket.TCP_RST) == 0) {
                sendRstForUnknown(h, s);
            }
            return;
        }
        if (isSyn) {
            if (s.seq == c.clientIsn && !c.finSent) {
                sendSynAck(c);               // SYN retransmission
            } else {
                closeConn(c);                // tuple reused: start over
                onSyn(key, h, s);
            }
            return;
        }
        c.lastActivityMs = System.currentTimeMillis();
        c.clientWindow = s.window;

        if ((s.flags & IpPacket.TCP_RST) != 0) {
            closeConn(c);
            return;
        }
        if ((s.flags & IpPacket.TCP_ACK) != 0) {
            onClientAck(c, s.ack);
            if (c.closed) return;
        }
        if (s.dataLength > 0 || (s.flags & IpPacket.TCP_FIN) != 0) {
            onClientDataSegment(c, packet, s);
        }
        if (!c.closed) {
            trySendToClient(c);
            updateOps(c);
            maybeCloseAfterFin(c);
        }
    }

    private void onSyn(String key, IpPacket.Header h, IpPacket.TcpSegment s) {
        if (IpPacket.isMulticastOrBroadcast(h.dst)) return;
        if (isVirtualAddr(h.dst) && s.dstPort != 53) {
            sendRstForSyn(h, s);
            return;
        }
        if (s.dstPort == 853) {
            // DNS-over-TLS: private encrypted DNS bypasses the
            // filter entirely; resetting it forces system DNS.
            listener.onIpBlocked(IpPacket.addrToString(h.dst));
            sendRstForSyn(h, s);
            return;
        }
        if ((s.dstPort == 80 || s.dstPort == 443 || s.dstPort == 8080
                || s.dstPort == 8443) && isHttpDnsIp(h.dst)) {
            // Force HTTPDNS/DoH clients back to system DNS.
            listener.onIpBlocked(IpPacket.addrToString(h.dst));
            sendRstForSyn(h, s);
            return;
        }
        String ipBlockedHost = decider.blockedHostForIp(h.dst);
        if (ipBlockedHost != null) {
            listener.onHost(ipBlockedHost, true);
            sendRstForSyn(h, s);
            return;
        }
        TcpConn c = new TcpConn();
        c.key = key;
        c.version = h.version;
        c.clientAddr = h.src;
        c.serverAddr = h.dst;
        c.clientPort = s.srcPort;
        c.serverPort = s.dstPort;
        c.clientIsn = s.seq;
        c.rcvNxt = addSeq(s.seq, 1);
        c.clientWindow = s.window;
        c.clientMss = s.mss > 0 ? Math.min(s.mss, MSS_CAP) : 536;
        c.ourIsn = random.nextInt() & 0xFFFFFFFFL;
        c.sndUna = c.ourIsn;
        c.sndNxt = addSeq(c.ourIsn, 1);
        long now = System.currentTimeMillis();
        c.lastActivityMs = now;
        c.lastAckProgressMs = now;
        c.inspector = new FirstFlight(s.dstPort);
        tcpConns.put(key, c);
        sendSynAck(c);
        if (c.inspector.decided()) {
            c.inspectionDone = true;
            startConnect(c);
        } else {
            // Web/DNS ports get the full inspection window. Other
            // ports are sniffed too, but a server-first protocol
            // there must not wait long for a banner.
            boolean webPort = s.dstPort == 80 || s.dstPort == 443
                    || s.dstPort == 53 || s.dstPort == 8080
                    || s.dstPort == 8443;
            c.inspectDeadlineMs = now + (webPort
                    ? INSPECT_TIMEOUT_MS : 600);
        }
    }

    private void sendSynAck(TcpConn c) {
        c.synAckSentMs = System.currentTimeMillis();
        byte[] seg = IpPacket.buildTcpSegment(
                c.version, c.serverAddr, c.clientAddr,
                c.serverPort, c.clientPort, c.ourIsn, c.rcvNxt,
                IpPacket.TCP_SYN | IpPacket.TCP_ACK, 65535, MSS_CAP,
                null, 0, 0);
        writer.write(IpPacket.build(c.version, c.serverAddr, c.clientAddr,
                IpPacket.PROTO_TCP, seg));
    }

    private void sendAck(TcpConn c) {
        int adv = advertisedWindow(c);
        c.lastAdvertisedWindow = adv;
        byte[] seg = IpPacket.buildTcpSegment(
                c.version, c.serverAddr, c.clientAddr,
                c.serverPort, c.clientPort, c.sndNxt, c.rcvNxt,
                IpPacket.TCP_ACK, adv, 0, null, 0, 0);
        writer.write(IpPacket.build(c.version, c.serverAddr, c.clientAddr,
                IpPacket.PROTO_TCP, seg));
    }

    private int advertisedWindow(TcpConn c) {
        int buffered = c.toServerBytes + c.reorderBytes;
        int adv = MAX_TO_SERVER - buffered;
        if (adv < 0) adv = 0;
        return Math.min(65535, adv);
    }

    private void sendRst(TcpConn c) {
        if (c.closed) return;
        byte[] seg = IpPacket.buildTcpSegment(
                c.version, c.serverAddr, c.clientAddr,
                c.serverPort, c.clientPort, c.sndNxt, c.rcvNxt,
                IpPacket.TCP_RST | IpPacket.TCP_ACK, 0, 0, null, 0, 0);
        writer.write(IpPacket.build(c.version, c.serverAddr, c.clientAddr,
                IpPacket.PROTO_TCP, seg));
    }

    private void sendRstForSyn(IpPacket.Header h, IpPacket.TcpSegment s) {
        byte[] seg = IpPacket.buildTcpSegment(
                h.version, h.dst, h.src, s.dstPort, s.srcPort,
                0, addSeq(s.seq, 1),
                IpPacket.TCP_RST | IpPacket.TCP_ACK, 0, 0, null, 0, 0);
        writer.write(IpPacket.build(h.version, h.dst, h.src,
                IpPacket.PROTO_TCP, seg));
    }

    private void sendRstForUnknown(IpPacket.Header h, IpPacket.TcpSegment s) {
        long seq;
        long ack;
        int flags;
        if ((s.flags & IpPacket.TCP_ACK) != 0) {
            seq = s.ack;
            ack = 0;
            flags = IpPacket.TCP_RST;
        } else {
            seq = 0;
            ack = addSeq(s.seq, s.dataLength
                    + ((s.flags & IpPacket.TCP_FIN) != 0 ? 1 : 0)
                    + ((s.flags & IpPacket.TCP_SYN) != 0 ? 1 : 0));
            flags = IpPacket.TCP_RST | IpPacket.TCP_ACK;
        }
        byte[] seg = IpPacket.buildTcpSegment(
                h.version, h.dst, h.src, s.dstPort, s.srcPort,
                seq, ack, flags, 0, 0, null, 0, 0);
        writer.write(IpPacket.build(h.version, h.dst, h.src,
                IpPacket.PROTO_TCP, seg));
    }

    private void onClientAck(TcpConn c, long ack) {
        int advance = seqDiff(ack, c.sndUna);
        int outstanding = seqDiff(c.sndNxt, c.sndUna);
        if (advance <= 0 || advance > outstanding) return;
        c.sndUna = ack;
        c.lastAckProgressMs = System.currentTimeMillis();
        c.rtoMs = 1000;
        while (!c.sentUnacked.isEmpty()) {
            SentChunk chunk = c.sentUnacked.peekFirst();
            long chunkEnd = addSeq(chunk.seq, chunk.data.length);
            int remain = seqDiff(chunkEnd, ack);
            if (remain <= 0) {
                c.sentUnacked.pollFirst();
            } else if (seqDiff(ack, chunk.seq) > 0) {
                int trim = chunk.data.length - remain;
                chunk.data = IpPacket.slice(chunk.data, trim, remain);
                chunk.seq = ack;
                break;
            } else {
                break;
            }
        }
        if (c.finSent && seqDiff(ack, c.sndNxt) >= 0) c.finAcked = true;
    }

    private void onClientDataSegment(TcpConn c, byte[] packet,
                                     IpPacket.TcpSegment s) {
        long seq = s.seq;
        byte[] data = s.dataLength > 0
                ? IpPacket.slice(packet, s.dataOffset, s.dataLength)
                : new byte[0];
        boolean fin = (s.flags & IpPacket.TCP_FIN) != 0;
        long finSeq = addSeq(seq, data.length);

        int rel = seqDiff(seq, c.rcvNxt);
        if (rel < 0) {
            // Retransmission: trim the already-received prefix.
            int overlap = -rel;
            if (overlap >= data.length) {
                data = new byte[0];
                seq = c.rcvNxt;
            } else {
                data = IpPacket.slice(data, overlap, data.length - overlap);
                seq = c.rcvNxt;
            }
            rel = 0;
        }
        if (rel == 0) {
            if (data.length > 0) {
                c.rcvNxt = addSeq(c.rcvNxt, data.length);
                deliverToServer(c, data);
                if (c.closed) return;
            }
            // Drain any buffered out-of-order data now contiguous.
            while (c.reorder.containsKey(c.rcvNxt)) {
                byte[] chunk = c.reorder.remove(c.rcvNxt);
                c.reorderBytes -= chunk.length;
                c.rcvNxt = addSeq(c.rcvNxt, chunk.length);
                deliverToServer(c, chunk);
                if (c.closed) return;
            }
            if (fin && finSeq == c.rcvNxt && !c.clientFin) {
                onClientFin(c);
            } else if (c.pendingFinSeq != null
                    && c.pendingFinSeq.longValue() == c.rcvNxt && !c.clientFin) {
                c.pendingFinSeq = null;
                onClientFin(c);
            }
            sendAck(c);
        } else {
            // Out of order: buffer within a bounded window, dup-ACK.
            if (rel < MAX_TO_SERVER && data.length > 0
                    && c.reorderBytes + data.length <= MAX_TO_SERVER
                    && !c.reorder.containsKey(seq)) {
                c.reorder.put(seq, data);
                c.reorderBytes += data.length;
            }
            if (fin) c.pendingFinSeq = finSeq;
            sendAck(c);
        }
    }

    private void onClientFin(TcpConn c) {
        c.clientFin = true;
        c.rcvNxt = addSeq(c.rcvNxt, 1);      // FIN consumes one seq
        if (!c.inspectionDone) {
            // No more data is coming; decide with what we have.
            c.inspector.giveUp();
            c.inspectionDone = true;
            if (!c.noServer) startConnect(c);
        }
        maybeShutdownOutput(c);
    }

    /** In-order client bytes: inspect first, then queue for the server. */
    private void deliverToServer(TcpConn c, byte[] data) {
        if (c.noServer) return;              // answered locally; ignore rest
        if (!c.inspectionDone) {
            int state = c.inspector.feed(data, 0, data.length);
            queueToServer(c, data);
            if (state == FirstFlight.HOST) {
                c.inspectionDone = true;
                String host = Blocklist.normalize(c.inspector.host);
                boolean blocked = decider.isBlocked(host);
                listener.onHost(host, blocked);
                if (blocked && c.serverPort == 53
                        && c.inspector.dnsQuery != null) {
                    // Answer DNS-over-TCP locally with the sinkhole
                    // response, then close gracefully.
                    c.noServer = true;
                    c.toServer.clear();
                    c.toServerBytes = 0;
                    c.toServerHeadOff = 0;
                    byte[] resp = DnsPacket.buildBlockedResponse(
                            c.inspector.dnsQuery, c.inspector.dnsQuery.length);
                    if (resp != null) {
                        byte[] framed = new byte[2 + resp.length];
                        IpPacket.writeU16(framed, 0, resp.length);
                        System.arraycopy(resp, 0, framed, 2, resp.length);
                        queueToClient(c, framed);
                    }
                    c.serverEof = true;      // FIN after the answer
                    trySendToClient(c);
                } else if (blocked) {
                    sendRst(c);
                    closeConn(c);
                } else {
                    startConnect(c);
                }
            } else if (state == FirstFlight.NO_HOST) {
                c.inspectionDone = true;
                startConnect(c);
            } else if (c.toServerBytes > 64 * 1024) {
                // First flight too large to judge; forward it.
                c.inspector.giveUp();
                c.inspectionDone = true;
                startConnect(c);
            }
            return;
        }
        queueToServer(c, data);
        flushToServer(c);
    }

    private void queueToServer(TcpConn c, byte[] data) {
        c.toServer.addLast(data);
        c.toServerBytes += data.length;
    }

    private void queueToClient(TcpConn c, byte[] data) {
        c.toClient.addLast(data);
        c.toClientBytes += data.length;
    }

    private void startConnect(TcpConn c) {
        if (c.closed || c.transport != null || c.noServer) return;
        try {
            TcpTransport transport = transports.openTcp();
            if (transport.socket() != null) protector.protect(transport.socket());
            c.transport = transport;
            c.connectStartMs = System.currentTimeMillis();
            InetAddress addr = InetAddress.getByAddress(c.serverAddr);
            boolean immediate = transport.connect(
                    new InetSocketAddress(addr, c.serverPort));
            if (immediate) {
                c.connected = true;
                c.selKey = transport.register(selector, SelectionKey.OP_READ, c);
                flushToServer(c);
                maybeShutdownOutput(c);
            } else {
                c.connecting = true;
                c.selKey = transport.register(selector, SelectionKey.OP_CONNECT, c);
            }
            updateOps(c);
        } catch (Exception e) {
            sendRst(c);
            closeConn(c);
        }
    }

    private void onConnectable(TcpConn c) {
        try {
            if (c.transport.finishConnect()) {
                c.connecting = false;
                c.connected = true;
                c.lastActivityMs = System.currentTimeMillis();
                flushToServer(c);
                maybeShutdownOutput(c);
                updateOps(c);
            }
        } catch (IOException e) {
            sendRst(c);
            closeConn(c);
        }
    }

    private void flushToServer(TcpConn c) {
        if (!c.connected || c.transport == null || c.closed) return;
        try {
            while (!c.toServer.isEmpty()) {
                byte[] head = c.toServer.peekFirst();
                ByteBuffer buf = ByteBuffer.wrap(
                        head, c.toServerHeadOff, head.length - c.toServerHeadOff);
                int written = c.transport.write(buf);
                if (written <= 0) break;
                c.toServerHeadOff += written;
                c.toServerBytes -= written;
                c.lastActivityMs = System.currentTimeMillis();
                if (c.toServerHeadOff >= head.length) {
                    c.toServer.pollFirst();
                    c.toServerHeadOff = 0;
                }
            }
        } catch (IOException e) {
            sendRst(c);
            closeConn(c);
            return;
        }
        // Reopen the window promptly if the client was throttled.
        if (advertisedWindow(c) - c.lastAdvertisedWindow > 16384) {
            sendAck(c);
        }
        maybeShutdownOutput(c);
        updateOps(c);
    }

    private void maybeShutdownOutput(TcpConn c) {
        if (c.clientFin && c.connected && c.toServerBytes == 0
                && !c.outputShutdown && c.transport != null) {
            c.transport.shutdownOutput();
            c.outputShutdown = true;
        }
    }

    private void onServerReadable(TcpConn c) {
        ByteBuffer buf = ByteBuffer.allocate(32 * 1024);
        try {
            int read = c.transport.read(buf);
            if (read < 0) {
                c.serverEof = true;
                updateOps(c);
                trySendToClient(c);
                maybeCloseAfterFin(c);
                return;
            }
            if (read == 0) return;
            c.lastActivityMs = System.currentTimeMillis();
            byte[] data = new byte[read];
            buf.flip();
            buf.get(data);
            queueToClient(c, data);
            trySendToClient(c);
            updateOps(c);
        } catch (IOException e) {
            // Server reset: tell the client and drop the flow.
            sendRst(c);
            closeConn(c);
        }
    }

    private void trySendToClient(TcpConn c) {
        if (c.closed) return;
        while (!c.toClient.isEmpty()) {
            int inFlight = seqDiff(c.sndNxt, c.sndUna);
            int windowAvail = c.clientWindow - inFlight;
            if (windowAvail <= 0) break;
            byte[] head = c.toClient.peekFirst();
            int remaining = head.length - c.toClientHeadOff;
            int chunkLen = Math.min(remaining,
                    Math.min(c.clientMss, windowAvail));
            byte[] chunk = IpPacket.slice(head, c.toClientHeadOff, chunkLen);
            byte[] seg = IpPacket.buildTcpSegment(
                    c.version, c.serverAddr, c.clientAddr,
                    c.serverPort, c.clientPort, c.sndNxt, c.rcvNxt,
                    IpPacket.TCP_PSH | IpPacket.TCP_ACK,
                    advertisedWindow(c), 0, chunk, 0, chunk.length);
            writer.write(IpPacket.build(c.version, c.serverAddr, c.clientAddr,
                    IpPacket.PROTO_TCP, seg));
            c.sentUnacked.addLast(new SentChunk(
                    c.sndNxt, chunk, System.currentTimeMillis()));
            c.sndNxt = addSeq(c.sndNxt, chunkLen);
            c.toClientHeadOff += chunkLen;
            c.toClientBytes -= chunkLen;
            if (c.toClientHeadOff >= head.length) {
                c.toClient.pollFirst();
                c.toClientHeadOff = 0;
            }
        }
        if (c.toClient.isEmpty() && (c.serverEof || c.noServer) && !c.finSent) {
            byte[] seg = IpPacket.buildTcpSegment(
                    c.version, c.serverAddr, c.clientAddr,
                    c.serverPort, c.clientPort, c.sndNxt, c.rcvNxt,
                    IpPacket.TCP_FIN | IpPacket.TCP_ACK,
                    advertisedWindow(c), 0, null, 0, 0);
            writer.write(IpPacket.build(c.version, c.serverAddr, c.clientAddr,
                    IpPacket.PROTO_TCP, seg));
            c.sndNxt = addSeq(c.sndNxt, 1);
            c.finSent = true;
        }
    }

    private void maybeCloseAfterFin(TcpConn c) {
        if (c.closed) return;
        if (c.finSent && c.finAcked && c.clientFin) {
            closeConn(c);
        } else if (c.noServer && c.finSent && c.finAcked) {
            closeConn(c);
        }
    }

    private void updateOps(TcpConn c) {
        if (c.transport == null || c.selKey == null || !c.selKey.isValid()) return;
        int ops = 0;
        if (c.connecting) {
            ops = SelectionKey.OP_CONNECT;
        } else if (c.connected) {
            if (!c.serverEof
                    && c.toClientBytes + unackedBytes(c) < MAX_TO_CLIENT) {
                ops |= SelectionKey.OP_READ;
            }
            if (c.toServerBytes > 0) ops |= SelectionKey.OP_WRITE;
        }
        try {
            c.selKey.interestOps(ops);
        } catch (Exception ignored) {
        }
    }

    private int unackedBytes(TcpConn c) {
        int total = 0;
        for (SentChunk chunk : c.sentUnacked) total += chunk.data.length;
        return total;
    }

    private void closeConn(TcpConn c) {
        if (c.closed) return;
        c.closed = true;
        tcpConns.remove(c.key);
        if (c.selKey != null) c.selKey.cancel();
        if (c.transport != null) {
            c.transport.close();
            c.transport = null;
        }
    }

    // ------------------------------------------------------------------
    // UDP NAT (NTP only in production; DNS is intercepted earlier)
    // ------------------------------------------------------------------
    private final class UdpNat {
        String key;
        int version;
        byte[] clientAddr;
        byte[] serverAddr;
        int clientPort;
        int serverPort;
        UdpTransport transport;
        SelectionKey selKey;
        long lastActivityMs;
    }

    private void onUdpPacket(byte[] packet, IpPacket.Header h,
                             IpPacket.UdpDatagram d) {
        if (!allowedUdpPorts.contains(d.dstPort)
                || IpPacket.isMulticastOrBroadcast(h.dst)) {
            listener.onUdpDropped();
            return;
        }
        String key = keyOf(h.version, h.src, d.srcPort, h.dst, d.dstPort);
        UdpNat nat = udpNats.get(key);
        try {
            if (nat == null) {
                nat = new UdpNat();
                nat.key = key;
                nat.version = h.version;
                nat.clientAddr = h.src;
                nat.serverAddr = h.dst;
                nat.clientPort = d.srcPort;
                nat.serverPort = d.dstPort;
                nat.transport = transports.openUdp();
                if (nat.transport.socket() != null) {
                    protector.protect(nat.transport.socket());
                }
                nat.transport.connect(new InetSocketAddress(
                        InetAddress.getByAddress(h.dst), d.dstPort));
                nat.selKey = nat.transport.register(
                        selector, SelectionKey.OP_READ, nat);
                udpNats.put(key, nat);
            }
            nat.lastActivityMs = System.currentTimeMillis();
            ByteBuffer buf = ByteBuffer.wrap(packet, d.dataOffset, d.dataLength);
            nat.transport.write(buf);   // drop silently if it would block
        } catch (Exception e) {
            if (nat != null) closeNat(nat);
        }
    }

    private void onUdpReadable(UdpNat nat) {
        try {
            ByteBuffer buf = ByteBuffer.allocate(65535);
            int read = nat.transport.read(buf);
            if (read <= 0) return;
            nat.lastActivityMs = System.currentTimeMillis();
            byte[] data = new byte[read];
            buf.flip();
            buf.get(data);
            byte[] dg = IpPacket.buildUdpDatagram(
                    nat.version, nat.serverAddr, nat.clientAddr,
                    nat.serverPort, nat.clientPort, data, 0, data.length);
            writer.write(IpPacket.build(nat.version, nat.serverAddr,
                    nat.clientAddr, IpPacket.PROTO_UDP, dg));
        } catch (IOException e) {
            closeNat(nat);
        }
    }

    private void closeNat(UdpNat nat) {
        udpNats.remove(nat.key);
        if (nat.selKey != null) nat.selKey.cancel();
        if (nat.transport != null) {
            nat.transport.close();
            nat.transport = null;
        }
    }

    // ------------------------------------------------------------------
    // Timers: inspection/connect timeouts, retransmission, idle reaping
    // ------------------------------------------------------------------
    private void timers(long now) {
        List<TcpConn> conns = new ArrayList<>(tcpConns.values());
        for (TcpConn c : conns) {
            if (c.closed) continue;
            if (!c.inspectionDone && now > c.inspectDeadlineMs) {
                c.inspector.giveUp();
                c.inspectionDone = true;
                startConnect(c);
            }
            if (c.connecting && now - c.connectStartMs > CONNECT_TIMEOUT_MS) {
                sendRst(c);
                closeConn(c);
                continue;
            }
            // SYN-ACK retransmission until the client ACKs it.
            if (c.sndUna == c.ourIsn && !c.finSent
                    && now - c.synAckSentMs > 1000 && c.synAckRetries < 5) {
                c.synAckRetries++;
                sendSynAck(c);
            }
            // Data retransmission on RTO with backoff.
            if (!c.sentUnacked.isEmpty()
                    && now - c.lastAckProgressMs > c.rtoMs) {
                SentChunk oldest = c.sentUnacked.peekFirst();
                if (now - oldest.lastSentMs > c.rtoMs) {
                    byte[] seg = IpPacket.buildTcpSegment(
                            c.version, c.serverAddr, c.clientAddr,
                            c.serverPort, c.clientPort, oldest.seq, c.rcvNxt,
                            IpPacket.TCP_PSH | IpPacket.TCP_ACK,
                            advertisedWindow(c), 0,
                            oldest.data, 0, oldest.data.length);
                    writer.write(IpPacket.build(c.version, c.serverAddr,
                            c.clientAddr, IpPacket.PROTO_TCP, seg));
                    oldest.lastSentMs = now;
                    c.rtoMs = Math.min(c.rtoMs * 2, 8000);
                }
            }
            // FIN retransmission if its ACK never arrives.
            if (c.finSent && !c.finAcked && c.toClient.isEmpty()
                    && c.sentUnacked.isEmpty()
                    && now - c.lastAckProgressMs > 2000) {
                byte[] seg = IpPacket.buildTcpSegment(
                        c.version, c.serverAddr, c.clientAddr,
                        c.serverPort, c.clientPort, addSeq(c.sndNxt, -1),
                        c.rcvNxt, IpPacket.TCP_FIN | IpPacket.TCP_ACK,
                        advertisedWindow(c), 0, null, 0, 0);
                writer.write(IpPacket.build(c.version, c.serverAddr,
                        c.clientAddr, IpPacket.PROTO_TCP, seg));
                c.lastAckProgressMs = now;
            }
            if (now - c.lastActivityMs > TCP_IDLE_MS) {
                closeConn(c);
            }
        }
        List<UdpNat> nats = new ArrayList<>(udpNats.values());
        for (UdpNat nat : nats) {
            if (now - nat.lastActivityMs > UDP_IDLE_MS) closeNat(nat);
        }
    }

    // ------------------------------------------------------------------
    // Sequence arithmetic (mod 2^32)
    // ------------------------------------------------------------------
    static long addSeq(long seq, long delta) {
        return (seq + delta) & 0xFFFFFFFFL;
    }

    /** Signed distance a-b in sequence space. */
    static int seqDiff(long a, long b) {
        return (int) (a - b);
    }
}
