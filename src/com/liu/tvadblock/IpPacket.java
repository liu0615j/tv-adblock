package com.liu.tvadblock;

/**
 * Pure-Java IPv4/IPv6 packet parsing and building for the full-tunnel
 * ("全拦强力") mode. No Android APIs, so it is unit-tested on a
 * desktop JVM. Only TCP (6) and UDP (17) payloads are understood;
 * IPv4 fragments and IPv6 extension headers are rejected (dropped by
 * the caller), which is acceptable for a TV ad blocker: fragmented
 * or extension-header traffic is vanishingly rare from video apps,
 * and dropping it cannot break the tunnel itself.
 */
public final class IpPacket {

    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    private IpPacket() {}

    /** Parsed IP header view over a packet buffer. */
    public static final class Header {
        public int version;          // 4 or 6
        public byte[] src;           // 4 or 16 bytes
        public byte[] dst;           // 4 or 16 bytes
        public int protocol;         // TCP or UDP
        public int payloadOffset;    // start of TCP/UDP header
        public int payloadLength;    // TCP/UDP header + data length
    }

    /** Parse an IPv4 or IPv6 packet; null if malformed/fragmented/ext. */
    public static Header parse(byte[] p, int len) {
        if (p == null || len < 20 || len > p.length) return null;
        int version = (p[0] >> 4) & 0xF;
        Header h = new Header();
        h.version = version;
        if (version == 4) {
            int ihl = (p[0] & 0xF) * 4;
            if (ihl < 20 || len < ihl) return null;
            int totalLen = u16(p, 2);
            if (totalLen < ihl || totalLen > len) totalLen = len;
            int frag = u16(p, 6);
            // MF flag or non-zero fragment offset: drop.
            if ((frag & 0x2000) != 0 || (frag & 0x1FFF) != 0) return null;
            h.protocol = p[9] & 0xFF;
            if (h.protocol != PROTO_TCP && h.protocol != PROTO_UDP) return null;
            h.src = slice(p, 12, 4);
            h.dst = slice(p, 16, 4);
            h.payloadOffset = ihl;
            h.payloadLength = totalLen - ihl;
            return h;
        }
        if (version == 6) {
            if (len < 40) return null;
            int payloadLen = u16(p, 4);
            if (payloadLen <= 0) return null;
            if (40 + payloadLen > len) payloadLen = len - 40;
            h.protocol = p[6] & 0xFF;
            // Extension headers (0,43,44,50,51,60,...) are dropped.
            if (h.protocol != PROTO_TCP && h.protocol != PROTO_UDP) return null;
            h.src = slice(p, 8, 16);
            h.dst = slice(p, 24, 16);
            h.payloadOffset = 40;
            h.payloadLength = payloadLen;
            return h;
        }
        return null;
    }

    /**
     * Build a complete IP packet carrying {@code payload} (a TCP
     * segment or UDP datagram whose checksum field the caller must
     * already have filled, or use {@link #buildTcpSegment} /
     * {@link #buildUdpDatagram} which fill it).
     */
    public static byte[] build(int version, byte[] src, byte[] dst,
                               int protocol, byte[] payload) {
        if (version == 4) {
            byte[] out = new byte[20 + payload.length];
            out[0] = 0x45;
            writeU16(out, 2, out.length);
            writeU16(out, 4, 0);          // identification
            writeU16(out, 6, 0x4000);     // DF, no fragmentation
            out[8] = 64;                  // TTL
            out[9] = (byte) protocol;
            System.arraycopy(src, 0, out, 12, 4);
            System.arraycopy(dst, 0, out, 16, 4);
            writeU16(out, 10, checksum(out, 0, 20));
            System.arraycopy(payload, 0, out, 20, payload.length);
            return out;
        }
        byte[] out = new byte[40 + payload.length];
        out[0] = 0x60;
        writeU16(out, 4, payload.length);
        out[6] = (byte) protocol;
        out[7] = 64;                      // hop limit
        System.arraycopy(src, 0, out, 8, 16);
        System.arraycopy(dst, 0, out, 24, 16);
        System.arraycopy(payload, 0, out, 40, payload.length);
        return out;
    }

    // ------------------------------------------------------------------
    // TCP
    // ------------------------------------------------------------------
    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;

    public static final class TcpSegment {
        public int srcPort;
        public int dstPort;
        public long seq;
        public long ack;
        public int flags;
        public int window;
        public int mss;              // from SYN options, 0 if absent
        public int headerLength;
        public int dataOffset;       // absolute offset into packet
        public int dataLength;
    }

    public static TcpSegment parseTcp(byte[] p, Header h) {
        if (h.protocol != PROTO_TCP || h.payloadLength < 20) return null;
        int off = h.payloadOffset;
        TcpSegment s = new TcpSegment();
        s.srcPort = u16(p, off);
        s.dstPort = u16(p, off + 2);
        s.seq = u32(p, off + 4);
        s.ack = u32(p, off + 8);
        s.headerLength = ((p[off + 12] >> 4) & 0xF) * 4;
        if (s.headerLength < 20 || s.headerLength > h.payloadLength) return null;
        s.flags = p[off + 13] & 0x3F;
        s.window = u16(p, off + 14);
        s.dataOffset = off + s.headerLength;
        s.dataLength = h.payloadLength - s.headerLength;
        s.mss = 0;
        // Walk options for MSS (kind 2, length 4).
        int pos = off + 20;
        int end = off + s.headerLength;
        while (pos < end) {
            int kind = p[pos] & 0xFF;
            if (kind == 0) break;
            if (kind == 1) { pos++; continue; }
            if (pos + 1 >= end) break;
            int olen = p[pos + 1] & 0xFF;
            if (olen < 2 || pos + olen > end) break;
            if (kind == 2 && olen == 4) s.mss = u16(p, pos + 2);
            pos += olen;
        }
        return s;
    }

    /**
     * Build a TCP segment with correct checksum. {@code mssOption}
     * > 0 adds an MSS option (used on SYN-ACK); no window scaling is
     * ever negotiated, so the advertised window is the real window.
     */
    public static byte[] buildTcpSegment(int version, byte[] src, byte[] dst,
                                         int srcPort, int dstPort,
                                         long seq, long ack, int flags,
                                         int window, int mssOption,
                                         byte[] data, int dataOff, int dataLen) {
        int headerLen = mssOption > 0 ? 24 : 20;
        byte[] seg = new byte[headerLen + dataLen];
        writeU16(seg, 0, srcPort);
        writeU16(seg, 2, dstPort);
        writeU32(seg, 4, seq);
        writeU32(seg, 8, ack);
        seg[12] = (byte) ((headerLen / 4) << 4);
        seg[13] = (byte) flags;
        writeU16(seg, 14, window);
        if (mssOption > 0) {
            seg[20] = 2;
            seg[21] = 4;
            writeU16(seg, 22, mssOption);
        }
        if (dataLen > 0) System.arraycopy(data, dataOff, seg, headerLen, dataLen);
        int csum = transportChecksum(version, src, dst, PROTO_TCP, seg, seg.length);
        writeU16(seg, 16, csum);
        return seg;
    }

    // ------------------------------------------------------------------
    // UDP
    // ------------------------------------------------------------------
    public static final class UdpDatagram {
        public int srcPort;
        public int dstPort;
        public int dataOffset;
        public int dataLength;
    }

    public static UdpDatagram parseUdp(byte[] p, Header h) {
        if (h.protocol != PROTO_UDP || h.payloadLength < 8) return null;
        int off = h.payloadOffset;
        int udpLen = u16(p, off + 4);
        if (udpLen < 8) return null;
        if (udpLen > h.payloadLength) udpLen = h.payloadLength;
        UdpDatagram d = new UdpDatagram();
        d.srcPort = u16(p, off);
        d.dstPort = u16(p, off + 2);
        d.dataOffset = off + 8;
        d.dataLength = udpLen - 8;
        return d;
    }

    public static byte[] buildUdpDatagram(int version, byte[] src, byte[] dst,
                                          int srcPort, int dstPort,
                                          byte[] data, int dataOff, int dataLen) {
        byte[] dg = new byte[8 + dataLen];
        writeU16(dg, 0, srcPort);
        writeU16(dg, 2, dstPort);
        writeU16(dg, 4, dg.length);
        if (dataLen > 0) System.arraycopy(data, dataOff, dg, 8, dataLen);
        int csum = transportChecksum(version, src, dst, PROTO_UDP, dg, dg.length);
        writeU16(dg, 6, csum == 0 ? 0xFFFF : csum);
        return dg;
    }

    // ------------------------------------------------------------------
    // Checksums / helpers (public for desktop tests)
    // ------------------------------------------------------------------
    public static int checksum(byte[] b, int off, int len) {
        long sum = 0;
        for (int i = 0; i + 1 < len; i += 2) sum += u16(b, off + i);
        if ((len & 1) == 1) sum += (b[off + len - 1] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }

    /** TCP/UDP checksum including the IPv4/IPv6 pseudo-header. */
    public static int transportChecksum(int version, byte[] src, byte[] dst,
                                        int protocol, byte[] segment, int segLen) {
        long sum = 0;
        for (int i = 0; i + 1 < src.length; i += 2) sum += u16(src, i);
        for (int i = 0; i + 1 < dst.length; i += 2) sum += u16(dst, i);
        if (version == 6) {
            sum += (segLen >> 16) & 0xFFFF;
            sum += segLen & 0xFFFF;
            sum += protocol;
        } else {
            sum += protocol;
            sum += segLen;
        }
        for (int i = 0; i + 1 < segLen; i += 2) sum += u16(segment, i);
        if ((segLen & 1) == 1) sum += (segment[segLen - 1] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }

    /** Verify a received TCP/UDP checksum; used by tests. */
    public static boolean verifyTransportChecksum(byte[] packet, Header h) {
        byte[] seg = slice(packet, h.payloadOffset, h.payloadLength);
        return transportChecksum(h.version, h.src, h.dst, h.protocol,
                seg, seg.length) == 0;
    }

    public static int u16(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    public static long u32(byte[] b, int off) {
        return ((long) (b[off] & 0xFF) << 24)
                | ((long) (b[off + 1] & 0xFF) << 16)
                | ((long) (b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    public static void writeU16(byte[] b, int off, int v) {
        b[off] = (byte) ((v >> 8) & 0xFF);
        b[off + 1] = (byte) (v & 0xFF);
    }

    public static void writeU32(byte[] b, int off, long v) {
        b[off] = (byte) ((v >> 24) & 0xFF);
        b[off + 1] = (byte) ((v >> 16) & 0xFF);
        b[off + 2] = (byte) ((v >> 8) & 0xFF);
        b[off + 3] = (byte) (v & 0xFF);
    }

    public static byte[] slice(byte[] b, int off, int len) {
        byte[] out = new byte[len];
        System.arraycopy(b, off, out, 0, len);
        return out;
    }

    /** Dotted/colon text form for logs and the recent-blocked list. */
    public static String addrToString(byte[] addr) {
        if (addr.length == 4) {
            return (addr[0] & 0xFF) + "." + (addr[1] & 0xFF) + "."
                    + (addr[2] & 0xFF) + "." + (addr[3] & 0xFF);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 16; i += 2) {
            if (i > 0) sb.append(':');
            sb.append(Integer.toHexString(u16(addr, i)));
        }
        return sb.toString();
    }

    public static boolean isMulticastOrBroadcast(byte[] addr) {
        if (addr.length == 4) {
            int first = addr[0] & 0xFF;
            if (first >= 224) return true;               // multicast/reserved
            return first == 255 && (addr[1] & 0xFF) == 255
                    && (addr[2] & 0xFF) == 255 && (addr[3] & 0xFF) == 255;
        }
        return (addr[0] & 0xFF) == 0xFF;                 // ff00::/8
    }
}
