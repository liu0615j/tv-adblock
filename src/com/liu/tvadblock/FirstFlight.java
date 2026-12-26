package com.liu.tvadblock;

import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;

/**
 * Inspects the first bytes a client sends on a TCP connection to
 * learn which host it is really talking to, even when the app
 * resolved the address out of sight (HTTPDNS / DoH / hard-coded IP):
 *
 *  - any port: TLS ClientHello SNI (server_name extension), sniffed
 *    from the first bytes so ad SDKs cannot dodge inspection by
 *    moving to 8443/8080 or another non-standard port
 *  - any port: HTTP Host header, sniffed the same way
 *  - port 53:  DNS-over-TCP question name (2-byte length prefix)
 *
 * The first flight may arrive in several TCP segments, so the caller
 * feeds bytes incrementally and gets one of:
 *  - NEED_MORE: cannot decide yet, keep buffering (bounded by caps)
 *  - HOST:      host name found in {@link #host}
 *  - NO_HOST:   decided; no host name available (not TLS/HTTP, no
 *               SNI, cap exceeded) — the caller forwards the flow
 *
 * Pure Java, desktop-tested. Parsing is defensive: any malformed
 * input resolves to NO_HOST (forward), never to a crash and never
 * to blocking a flow we could not identify.
 */
public final class FirstFlight {

    public static final int NEED_MORE = 0;
    public static final int HOST = 1;
    public static final int NO_HOST = 2;

    private static final int MAX_TLS_BUFFER = 20 * 1024;
    private static final int MAX_HTTP_BUFFER = 8 * 1024;
    private static final int MAX_DNS_BUFFER = 4 * 1024;

    private final int dstPort;
    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    private int state = NEED_MORE;
    public String host = null;
    /** For port 53: the raw DNS query once fully buffered. */
    public byte[] dnsQuery = null;

    public FirstFlight(int dstPort) {
        this.dstPort = dstPort;
    }

    public int state() { return state; }
    public boolean decided() { return state != NEED_MORE; }
    public int buffered() { return buffer.size(); }

    /** Feed the next in-order chunk; returns the (new) state. */
    public int feed(byte[] data, int off, int len) {
        if (state != NEED_MORE) return state;
        buffer.write(data, off, len);
        byte[] b = buffer.toByteArray();
        try {
            if (dstPort == 53) {
                state = inspectDnsTcp(b);
            } else if (b.length > 0 && (b[0] & 0xFF) == 0x16) {
                state = inspectTls(b);
            } else {
                // HTTP on any port; inspectHttp itself rejects
                // anything that is not an HTTP method prefix, so
                // binary protocols decide NO_HOST on the first chunk.
                state = inspectHttp(b);
            }
        } catch (Exception e) {
            state = NO_HOST;
        }
        return state;
    }

    /** Caller-side timeout: give up waiting and forward. */
    public void giveUp() {
        if (state == NEED_MORE) state = NO_HOST;
    }

    // ------------------------------------------------------------------
    // TLS ClientHello SNI
    // ------------------------------------------------------------------
    private int inspectTls(byte[] b) {
        if (b.length < 5) {
            // First bytes already tell us if this is a TLS handshake:
            // 0x16, then record version 0x03xx.
            if (b.length >= 1 && (b[0] & 0xFF) != 0x16) return NO_HOST;
            if (b.length >= 2 && (b[1] & 0xFF) != 0x03) return NO_HOST;
            return NEED_MORE;
        }
        if ((b[0] & 0xFF) != 0x16) return NO_HOST;      // not handshake
        if ((b[1] & 0xFF) != 0x03) return NO_HOST;      // not TLS version
        int recordLen = IpPacket.u16(b, 3);
        if (recordLen <= 0 || recordLen > 18 * 1024) return NO_HOST;
        if (b.length < 5 + recordLen) {
            return b.length > MAX_TLS_BUFFER ? NO_HOST : NEED_MORE;
        }
        // Handshake header: type(1)=1 ClientHello, length(3)
        int pos = 5;
        if ((b[pos] & 0xFF) != 1) return NO_HOST;
        int hsLen = ((b[pos + 1] & 0xFF) << 16)
                | ((b[pos + 2] & 0xFF) << 8) | (b[pos + 3] & 0xFF);
        int end = Math.min(5 + recordLen, pos + 4 + hsLen);
        pos += 4;
        // client_version(2) + random(32)
        pos += 34;
        if (pos >= end) return NO_HOST;
        // session_id
        int sidLen = b[pos] & 0xFF;
        pos += 1 + sidLen;
        if (pos + 2 > end) return NO_HOST;
        // cipher_suites
        int csLen = IpPacket.u16(b, pos);
        pos += 2 + csLen;
        if (pos >= end) return NO_HOST;
        // compression_methods
        int compLen = b[pos] & 0xFF;
        pos += 1 + compLen;
        if (pos + 2 > end) return NO_HOST;               // no extensions
        int extTotal = IpPacket.u16(b, pos);
        pos += 2;
        int extEnd = Math.min(end, pos + extTotal);
        while (pos + 4 <= extEnd) {
            int extType = IpPacket.u16(b, pos);
            int extLen = IpPacket.u16(b, pos + 2);
            pos += 4;
            if (pos + extLen > extEnd) return NO_HOST;
            if (extType == 0) {                          // server_name
                return parseServerName(b, pos, extLen);
            }
            pos += extLen;
        }
        return NO_HOST;                                  // no SNI present
    }

    private int parseServerName(byte[] b, int off, int len) {
        // server_name_list length(2), then entries:
        // name_type(1)=0 host_name, name length(2), name bytes.
        if (len < 2) return NO_HOST;
        int listLen = IpPacket.u16(b, off);
        int pos = off + 2;
        int end = Math.min(off + len, pos + listLen);
        while (pos + 3 <= end) {
            int nameType = b[pos] & 0xFF;
            int nameLen = IpPacket.u16(b, pos + 1);
            pos += 3;
            if (pos + nameLen > end) return NO_HOST;
            if (nameType == 0 && nameLen > 0 && nameLen <= 253) {
                host = new String(b, pos, nameLen,
                        Charset.forName("US-ASCII"));
                return HOST;
            }
            pos += nameLen;
        }
        return NO_HOST;
    }

    // ------------------------------------------------------------------
    // HTTP Host header
    // ------------------------------------------------------------------
    private int inspectHttp(byte[] b) {
        String head = new String(b, Charset.forName("ISO-8859-1"));
        int lineEnd = head.indexOf("\r\n");
        if (lineEnd < 0) {
            // Not even a full request line yet; bail out early if the
            // bytes cannot be the start of an HTTP method (e.g. a TLS
            // ClientHello arriving on port 80).
            if (!isHttpMethodPrefix(head)) return NO_HOST;
            return b.length > MAX_HTTP_BUFFER ? NO_HOST : NEED_MORE;
        }
        String requestLine = head.substring(0, lineEnd);
        if (!isHttpRequestLine(requestLine)) return NO_HOST;
        int headerEnd = head.indexOf("\r\n\r\n");
        if (headerEnd < 0) {
            return b.length > MAX_HTTP_BUFFER ? NO_HOST : NEED_MORE;
        }
        String[] lines = head.substring(0, headerEnd).split("\r\n");
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String name = line.substring(0, colon).trim();
            if (name.equalsIgnoreCase("host")) {
                String value = line.substring(colon + 1).trim();
                // Strip :port (leave IPv6 literals alone; they have
                // no host name to match anyway).
                if (!value.startsWith("[")) {
                    int portColon = value.lastIndexOf(':');
                    if (portColon > 0) value = value.substring(0, portColon);
                }
                if (value.isEmpty()) return NO_HOST;
                host = value;
                return HOST;
            }
        }
        return NO_HOST;
    }

    private static boolean isHttpMethodPrefix(String head) {
        String[] methods = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
                "OPTIONS ", "PATCH ", "CONNECT "};
        for (String m : methods) {
            if (m.startsWith(head) || head.startsWith(m)) return true;
        }
        return false;
    }

    private static boolean isHttpRequestLine(String line) {
        String[] methods = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
                "OPTIONS ", "PATCH ", "CONNECT "};
        for (String m : methods) {
            if (line.startsWith(m)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // DNS over TCP: 2-byte length + DNS message
    // ------------------------------------------------------------------
    private int inspectDnsTcp(byte[] b) {
        if (b.length < 2) return NEED_MORE;
        int msgLen = IpPacket.u16(b, 0);
        if (msgLen < 12 || msgLen > MAX_DNS_BUFFER) return NO_HOST;
        if (b.length < 2 + msgLen) return NEED_MORE;
        byte[] dns = new byte[msgLen];
        System.arraycopy(b, 2, dns, 0, msgLen);
        DnsPacket.Question q = DnsPacket.parseQuestion(dns, msgLen);
        if (q == null) return NO_HOST;
        dnsQuery = dns;
        host = q.name;
        return HOST;
    }
}
