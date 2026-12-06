package com.liu.tvadblock

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Minimal DNS + IPv4/UDP packet helpers.
 *
 * Only what the VPN service needs:
 *  - decode the queried name from a DNS request,
 *  - build a DNS answer that points the name at 0.0.0.0 (blocked),
 *  - rebuild an IPv4/UDP packet carrying a DNS response back to the client.
 *
 * UDP checksum is left as 0 (allowed for IPv4); the IPv4 header checksum
 * is recomputed properly.
 */
object DnsUtils {

    data class DnsQuery(
        val transactionId: Int,
        val qname: String,
        val qtype: Int,
        val questionSection: ByteArray, // bytes from offset 12 to end of question
        val questionLength: Int
    )

    /** Parse a DNS request payload. Returns null if it is not a valid query. */
    fun parseQuery(dns: ByteArray): DnsQuery? {
        if (dns.size < 12) return null
        val bb = ByteBuffer.wrap(dns).order(ByteOrder.BIG_ENDIAN)
        val id = bb.short.toInt() and 0xFFFF
        val flags = bb.short.toInt() and 0xFFFF
        val qdCount = bb.short.toInt() and 0xFFFF
        // Skip AN/NS/AR counts (6 bytes)
        if (qdCount != 1) return null
        // QR bit must be 0 (a query, not a response)
        if (flags and 0x8000 != 0) return null

        var pos = 12
        val labels = StringBuilder()
        while (pos < dns.size) {
            val len = dns[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if (len and 0xC0 != 0) return null // compression not expected in a query
            if (pos + 1 + len > dns.size) return null
            if (labels.isNotEmpty()) labels.append('.')
            labels.append(String(dns, pos + 1, len, Charsets.US_ASCII))
            pos += 1 + len
        }
        if (pos + 4 > dns.size) return null
        val qtype = ((dns[pos].toInt() and 0xFF) shl 8) or (dns[pos + 1].toInt() and 0xFF)
        val questionLength = (pos + 4) - 12
        val questionSection = dns.copyOfRange(12, pos + 4)
        return DnsQuery(id, labels.toString(), qtype, questionSection, questionLength)
    }

    /**
     * Build a DNS response for a blocked domain.
     * A (type 1) -> 0.0.0.0, TTL 60. AAAA / other types -> empty NOERROR
     * answer (so the client gets "no address" instead of the ad server).
     */
    fun buildBlockedResponse(query: DnsQuery): ByteArray {
        val hasAnswer = query.qtype == 1
        val out = ByteBuffer.allocate(12 + query.questionLength + if (hasAnswer) 16 else 0)
            .order(ByteOrder.BIG_ENDIAN)
        out.putShort(query.transactionId.toShort())
        out.putShort(0x8180.toShort()) // standard response, no error
        out.putShort(1) // QDCOUNT
        out.putShort(if (hasAnswer) 1 else 0) // ANCOUNT
        out.putShort(0) // NSCOUNT
        out.putShort(0) // ARCOUNT
        out.put(query.questionSection)
        if (hasAnswer) {
            out.putShort(0xC00C.toShort()) // pointer to QNAME at offset 12
            out.putShort(1) // TYPE A
            out.putShort(1) // CLASS IN
            out.putInt(60) // TTL
            out.putShort(4) // RDLENGTH
            out.put(0.toByte())
            out.put(0.toByte())
            out.put(0.toByte())
            out.put(0.toByte()) // 0.0.0.0
        }
        return out.array()
    }

    /** Rebuild an IPv4/UDP packet: swap src/dst, replace payload, fix checksums. */
    fun buildUdpResponse(requestPacket: ByteArray, dnsResponse: ByteArray): ByteArray? {
        if (requestPacket.size < 28) return null
        val ihl = (requestPacket[0].toInt() and 0x0F) * 4
        if (ihl < 20 || requestPacket.size < ihl + 8) return null
        val totalLen = ihl + 8 + dnsResponse.size
        val out = ByteArray(totalLen)
        // IPv4 header: copy, swap addresses, fix total length + checksum
        System.arraycopy(requestPacket, 0, out, 0, ihl)
        out[2] = (totalLen shr 8).toByte()
        out[3] = totalLen.toByte()
        // swap src (12..15) and dst (16..19)
        val src = requestPacket.copyOfRange(12, 16)
        val dst = requestPacket.copyOfRange(16, 20)
        System.arraycopy(dst, 0, out, 12, 4)
        System.arraycopy(src, 0, out, 16, 4)
        // zero checksum fields, then compute IPv4 header checksum
        out[10] = 0
        out[11] = 0
        val csum = ipChecksum(out, 0, ihl)
        out[10] = (csum shr 8).toByte()
        out[11] = csum.toByte()
        // UDP header: swap ports, fix length, checksum = 0 (optional in IPv4)
        val udp = ihl
        val srcPort = requestPacket.copyOfRange(udp, udp + 2)
        val dstPort = requestPacket.copyOfRange(udp + 2, udp + 4)
        System.arraycopy(dstPort, 0, out, udp, 2)
        System.arraycopy(srcPort, 0, out, udp + 2, 2)
        val udpLen = 8 + dnsResponse.size
        out[udp + 4] = (udpLen shr 8).toByte()
        out[udp + 5] = udpLen.toByte()
        out[udp + 6] = 0
        out[udp + 7] = 0
        System.arraycopy(dnsResponse, 0, out, udp + 8, dnsResponse.size)
        return out
    }

    fun ipChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i + 1 < offset + length) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < offset + length) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while (sum ushr 16 > 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }
}
