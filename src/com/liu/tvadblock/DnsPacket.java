package com.liu.tvadblock;

import java.io.ByteArrayOutputStream;

/**
 * Minimal DNS message parsing / blocked-response building.
 * Pure Java (no Android APIs) so it can be unit-tested on a desktop JVM.
 *
 * Blocked answers use NOERROR with a sinkhole address (0.0.0.0 for A,
 * :: for AAAA) and a short TTL. Compared with NXDOMAIN this makes most
 * ad SDKs and players fail fast and move on instead of retrying or
 * sitting on a black screen; compared with dropping the query there is
 * no multi-second DNS timeout.
 */
public final class DnsPacket {

    public static final int TYPE_A = 1;
    public static final int TYPE_AAAA = 28;

    private DnsPacket() {}

    public static final class Question {
        public final String name;
        public final int qtype;
        public final int qclass;
        /** Offset just past the question section. */
        public final int endOffset;

        Question(String name, int qtype, int qclass, int endOffset) {
            this.name = name;
            this.qtype = qtype;
            this.qclass = qclass;
            this.endOffset = endOffset;
        }
    }

    /** Parse the first question of a DNS query; null if malformed. */
    public static Question parseQuestion(byte[] msg, int len) {
        if (msg == null || len < 17 || len > msg.length) return null;
        int qdCount = u16(msg, 4);
        if (qdCount < 1) return null;

        StringBuilder name = new StringBuilder();
        int pos = 12;
        int guard = 0;
        while (true) {
            if (pos >= len) return null;
            int labelLen = msg[pos] & 0xFF;
            if (labelLen == 0) { pos++; break; }
            if ((labelLen & 0xC0) != 0) return null; // compression not valid here
            if (pos + 1 + labelLen > len) return null;
            if (name.length() > 0) name.append('.');
            for (int i = 0; i < labelLen; i++) {
                name.append((char) (msg[pos + 1 + i] & 0xFF));
            }
            pos += 1 + labelLen;
            if (++guard > 64 || name.length() > 253) return null;
        }
        if (pos + 4 > len) return null;
        int qtype = u16(msg, pos);
        int qclass = u16(msg, pos + 2);
        return new Question(name.toString(), qtype, qclass, pos + 4);
    }

    /**
     * Build a sinkhole response for a blocked query, or null if the
     * query cannot be parsed. A -> 0.0.0.0, AAAA -> ::, other types ->
     * NOERROR with no answers (NODATA), which also fails fast.
     */
    public static byte[] buildBlockedResponse(byte[] query, int len) {
        Question q = parseQuestion(query, len);
        if (q == null) return null;

        ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        // ID copied from query
        out.write(query[0]); out.write(query[1]);
        // Flags: QR=1, opcode copied, AA=0, TC=0, RD copied, RA=1, RCODE=0
        int queryFlags = u16(query, 2);
        int flags = 0x8000 | (queryFlags & 0x7800) | (queryFlags & 0x0100) | 0x0080;
        writeU16(out, flags);
        writeU16(out, 1); // QDCOUNT
        boolean hasAnswer = (q.qtype == TYPE_A || q.qtype == TYPE_AAAA);
        writeU16(out, hasAnswer ? 1 : 0); // ANCOUNT
        writeU16(out, 0); // NSCOUNT
        writeU16(out, 0); // ARCOUNT
        // Question section copied verbatim
        out.write(query, 12, q.endOffset - 12);
        if (hasAnswer) {
            // Name pointer to the question name
            out.write(0xC0); out.write(0x0C);
            writeU16(out, q.qtype);
            writeU16(out, q.qclass);
            // TTL 60s: long enough to avoid re-query storms, short
            // enough that switching mode takes effect quickly.
            out.write(0); out.write(0); out.write(0); out.write(60);
            if (q.qtype == TYPE_A) {
                writeU16(out, 4);
                out.write(0); out.write(0); out.write(0); out.write(0);
            } else {
                writeU16(out, 16);
                for (int i = 0; i < 16; i++) out.write(0);
            }
        }
        return out.toByteArray();
    }

    private static int u16(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static void writeU16(ByteArrayOutputStream out, int v) {
        out.write((v >> 8) & 0xFF);
        out.write(v & 0xFF);
    }
}
