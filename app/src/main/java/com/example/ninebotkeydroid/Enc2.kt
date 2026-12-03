package com.example.ninebotkeydroid

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * 九号 Enc2（BleEncryption2）帧编解码与加密。
 *
 * 线格式：5A A5 <len=payload字节数> <body=payload+4> <tag4> <serial2>，总长 = len + 13。
 * body = [src, dst, cmd, idx, payload...]；App 固定 src=0x3E。
 *
 * 加密：会话密钥 = SHA-1(蓝牙名末16字节UTF-8 ‖ 16字节认证参数) 前 16 字节（无认证参数时以
 * 16 字节协议常量补位）；AES-128 自定义 CTR 密钥流 + CBC-MAC 变体 4 字节 tag；
 * tx/rx 序号 32 位、从会话建立起单调递增，重放/回退帧抛 [Enc2.Stale]。
 * 会话建立前（序号 0）走掩码明文：body 与 AES(常量) 异或 + 16 位反码和校验。
 *
 * 与 CarWithin iOS V2Crypto / NinebotDashX Enc2 行为一致，测试向量见 README。
 */
object Enc2 {

    /** 协议常量（密钥派生占位 / 初始掩码种子）。 */
    val CONSTANT = byteArrayOf(
        0x97.toByte(), 0xcf.toByte(), 0xb8.toByte(), 0x02, 0x84.toByte(), 0x41.toByte(),
        0x43.toByte(), 0xde.toByte(), 0x56, 0x00, 0x2b.toByte(), 0x3b.toByte(),
        0x34, 0x78, 0x0a, 0x5d,
    )

    const val SRC_APP = 0x3e
    const val DST_AUTH = 0x04

    const val CMD_READ_PARAM = 0x5b   // 0x04 -> App：返回 16 字节认证参数 + 车辆序列号
    const val CMD_SET_PWD = 0x5c      // App -> 0x04：下发新密码；车回 idx=0 就绪 / idx=1 已按键
    const val CMD_AUTH = 0x5d         // App -> 0x04：用密码认证（payload=序列号）；idx=1 通过

    class Frame(val src: Int, val dst: Int, val cmd: Int, val idx: Int, val payload: ByteArray)

    /** 序号回退/重放：本链路已消费，静默丢弃。 */
    class Stale : Exception()

    /** 帧格式或认证校验失败。 */
    class Bad(message: String) : Exception(message)

    /**
     * 单会话加解密器。串行使用：encode/decode 各自维护 tx/rx，必须按收发顺序调用。
     * 生命周期：构造（仅蓝牙名派生初始密钥）→ startSession(认证参数) → 需要时 upgradeKey(密码)。
     */
    class Crypto(name: String) {
        private val nameKey: ByteArray =
            name.toByteArray(Charsets.UTF_8).takeLast(16).toByteArray().copyOf(16)
        private var auth = ByteArray(16)
        private var tx = 0L
        private var rx = 0L
        private var aes: Cipher = derive(nameKey, null)

        /** 收到 0x5B 响应后调用：切换到会话密钥，tx/rx 从 1 起算。 */
        fun startSession(authParameter: ByteArray) {
            require(authParameter.size == 16) { "认证参数必须 16 字节" }
            auth = authParameter.copyOf()
            tx = 1
            rx = 1
            aes = derive(nameKey, auth)
        }

        /** 回到会话密钥（验证密码失败后恢复用）。 */
        fun sessionKey() {
            aes = derive(nameKey, auth)
        }

        /** 用车辆密码升级密钥（0x5D 认证 / 0x5C 配对语义）。只取前 16 字节。 */
        fun upgradeKey(password: ByteArray) {
            aes = derive(password, auth)
        }

        fun encode(dst: Int, cmd: Int, idx: Int = 0, payload: ByteArray = byteArrayOf()): ByteArray {
            require(payload.size <= 242) { "payload 超长" }
            val body = byteArrayOf(SRC_APP.toByte(), dst.toByte(), cmd.toByte(), idx.toByte()) + payload
            val header = byteArrayOf(0x5a, 0xa5.toByte(), payload.size.toByte())
            val previous = maxOf(tx, rx)
            return if (previous == 0L) {
                val sum = checksum(body)
                header + xorMask(body) +
                    byteArrayOf(0, 0, (sum and 0xff).toByte(), (sum shr 8).toByte(), 0, 0)
            } else {
                check(previous < 0xffffffffL) { "序号耗尽" }
                tx = previous + 1
                val nonce = nonce(tx)
                header + crypt(body, nonce) + tag(header, body, nonce) +
                    byteArrayOf((tx shr 8).toByte(), tx.toByte())
            }
        }

        fun decode(wire: ByteArray): Frame {
            if (wire.size < 13 ||
                wire[0].toInt() and 0xff != 0x5a || wire[1].toInt() and 0xff != 0xa5 ||
                wire[2].toInt() and 0xff > 242 || wire.size != (wire[2].toInt() and 0xff) + 13
            ) throw Bad("帧格式错误")
            val end = wire.size - 6
            val header = wire.copyOfRange(0, 3)
            val ciphertext = wire.copyOfRange(3, end)
            val low = ((wire[wire.size - 2].toInt() and 0xff) shl 8) or (wire.last().toInt() and 0xff)
            var high = rx and 0xffff0000L
            if (low and 0x8000 == 0 && rx and 0x8000L != 0L) high += 0x10000
            val serial = high or low.toLong()
            val body: ByteArray = if (serial == 0L) {
                if (rx != 0L || tx != 0L) throw Stale()
                xorMask(ciphertext).also { plain ->
                    val expected = (wire[end + 2].toInt() and 0xff) or ((wire[end + 3].toInt() and 0xff) shl 8)
                    if (checksum(plain) != expected) throw Bad("初始帧校验失败")
                }
            } else {
                if (serial <= rx || serial > 0xffffffffL) throw Stale()
                val nonce = nonce(serial)
                crypt(ciphertext, nonce).also { plain ->
                    if (!MessageDigest.isEqual(tag(header, plain, nonce), wire.copyOfRange(end, end + 4))) {
                        throw Bad("帧认证失败")
                    }
                    rx = serial
                }
            }
            return Frame(
                body[0].toInt() and 0xff, body[1].toInt() and 0xff,
                body[2].toInt() and 0xff, body[3].toInt() and 0xff,
                body.copyOfRange(4, body.size),
            )
        }

        private fun derive(first: ByteArray, second: ByteArray?): Cipher {
            val digest = MessageDigest.getInstance("SHA-1")
                .digest(first.copyOf(16) + (second?.copyOf(16) ?: CONSTANT))
            return Cipher.getInstance("AES/ECB/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(digest.copyOf(16), "AES"))
            }
        }

        private fun nonce(serial: Long) = byteArrayOf(
            (serial shr 24).toByte(), (serial shr 16).toByte(),
            (serial shr 8).toByte(), serial.toByte(),
        ) + auth.copyOf(8)

        private fun xorMask(input: ByteArray): ByteArray {
            val mask = aes.doFinal(CONSTANT)
            return ByteArray(input.size) { (input[it].toInt() xor mask[it % 16].toInt()).toByte() }
        }

        private fun crypt(input: ByteArray, nonce: ByteArray): ByteArray {
            val output = input.copyOf()
            var block = 0
            while (block * 16 < output.size) {
                val start = block * 16
                val mask = aes.doFinal(byteArrayOf(1) + nonce + byteArrayOf(0, 0, (block + 1).toByte()))
                for (i in 0 until minOf(16, output.size - start)) {
                    output[start + i] = (output[start + i].toInt() xor mask[i].toInt()).toByte()
                }
                block++
            }
            return output
        }

        private fun tag(header: ByteArray, body: ByteArray, nonce: ByteArray): ByteArray {
            var result = aes.doFinal(byteArrayOf(0x59) + nonce + byteArrayOf(0, 0, body.size.toByte()))
            result = aes.doFinal(xor(result, header))
            var start = 0
            while (start < body.size) {
                result = aes.doFinal(xor(result, body.copyOfRange(start, minOf(start + 16, body.size))))
                start += 16
            }
            return xor(result, aes.doFinal(byteArrayOf(1) + nonce + byteArrayOf(0, 0, 0))).copyOf(4)
        }

        private fun xor(block: ByteArray, data: ByteArray) = block.copyOf().apply {
            for (i in data.indices) this[i] = (this[i].toInt() xor data[i].toInt()).toByte()
        }

        private fun checksum(data: ByteArray): Int {
            var sum = 0
            for (b in data) sum += b.toInt() and 0xff
            return sum.inv() and 0xffff
        }
    }

    /** 通知字节流重组：同步 5A A5，len ≤ 242，攒满 len+13 交付整帧。 */
    class Assembler {
        private val buffer = ByteArray(255)
        private var count = 0

        fun append(bytes: ByteArray, frame: (ByteArray) -> Unit) {
            for (byte in bytes) {
                val value = byte.toInt() and 0xff
                if (count == 0 && value != 0x5a) continue
                if (count == 1 && value != 0xa5) {
                    count = if (value == 0x5a) 1 else 0
                    continue
                }
                if (count == 2 && value > 242) {
                    count = 0
                    continue
                }
                buffer[count++] = byte
                if (count >= 3 && count == (buffer[2].toInt() and 0xff) + 13) {
                    val wire = buffer.copyOf(count)
                    count = 0
                    frame(wire)
                }
            }
        }
    }

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun hexBytes(text: String): ByteArray {
        val s = text.trim().replace(":", "").replace(" ", "")
        require(s.length % 2 == 0 && s.length in 2..128) { "需要 2~128 位偶数 hex" }
        return ByteArray(s.length / 2) { i ->
            val high = Character.digit(s[i * 2], 16)
            val low = Character.digit(s[i * 2 + 1], 16)
            require(high >= 0 && low >= 0) { "第 ${i * 2 + 1} 位不是合法 hex" }
            ((high shl 4) or low).toByte()
        }
    }
}
