package com.example.ninebotkeydroid

/**
 * 九号车辆广播解析。厂商数据最后一字节为前面所有字节之和的反码校验；
 * 版本字节位置随厂商 ID 不同：0x424E 取 data[1]、0x434E 取 data[2]、0x0F1F 取 data[0] 低 4 位。
 * 版本须为 2 或 3；0x0F1F 内部为 TLV（marker 高 3 位类型 / 低 5 位长度），类型 1~3 段携带序列号。
 */
object Adv {

    val COMPANIES = intArrayOf(0x0f1f, 0x434e, 0x424e)

    data class Parsed(val version: Int, val serialLength: Int)

    /** 解析成功返回版本与序列号长度（0 表示广播未携带序列号段），否则 null。 */
    fun parse(company: Int, data: ByteArray): Parsed? {
        if (data.size < 2) return null
        val end = data.lastIndex
        var sum = 0
        for (i in 0 until end) sum += data[i].toInt() and 0xff
        if ((sum.inv() and 0xff) != (data[end].toInt() and 0xff)) return null
        val version = when (company) {
            0x424e -> {
                if (end < 2 || (data[0].toInt() and 0xff in 1..15 && end < 4)) return null
                data[1].toInt() and 0xff
            }
            0x434e -> if (end >= 3) data[2].toInt() and 0xff else return null
            0x0f1f -> data[0].toInt() and 0x0f
            else -> return null
        }
        if (version !in 2..3) return null
        if (company != 0x0f1f) return Parsed(version, 0)
        var offset = 1
        var serialLength = 0
        while (offset < end) {
            val marker = data[offset++].toInt() and 0xff
            val type = marker shr 5
            val length = marker and 31
            if (offset + length > end || (type == 0 && length != 2)) return null
            if (type in 1..3) {
                if (length == 0) return null
                serialLength = length
            }
            offset += length
        }
        return Parsed(version, serialLength)
    }
}
