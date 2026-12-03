package com.example.ninebotkeydroid

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import java.security.SecureRandom
import java.util.ArrayDeque
import java.util.UUID

data class Vehicle(
    val address: String,
    val name: String,
    val serialLength: Int,
    val version: Int,
    val rssi: Int,
) {
    override fun toString() = "$name   ver=$version  SN=${serialLength}B  rssi=$rssi"
}

/** 已取得的凭证（全部为 hex 字符串，可直接进 NinebotDash）。 */
data class Credential(
    val snHex: String,
    val pwdHex: String,
    val btName: String,
    val authParamHex: String,
    val advVersion: Int,
)

/**
 * 九号车 BLE 取证会话：扫描 / 连接 / 读认证参数(0x5B) / 验证已有密码(0x5D) /
 * 配对生成新密码(0x5C，需按车上 P 键)。所有回调都在主线程；同一时刻只有一条指令在途。
 * 状态流转：IDLE → CONNECT → MTU → DISCOVER → READY → {VERIFY | PAIR → PAIR_AUTH}。
 */
@SuppressLint("MissingPermission")
class VehicleLink(private val context: Context, private val listener: Listener) {

    interface Listener {
        fun onLog(line: String)
        fun onStatus(text: String)
        fun onDevices(devices: List<Vehicle>)
        fun onConnected(name: String)
        fun onParams(authParamHex: String, snHex: String)
        fun onVerifyResult(valid: Boolean, detail: String)
        fun onPairNeedButton()
        fun onCredential(credential: Credential, fromPairing: Boolean)
        fun onDisconnected(message: String)
    }

    private enum class Phase { IDLE, SCAN, CONNECT, MTU, DISCOVER, READY, VERIFY, PAIR, PAIR_AUTH }

    private val main = Handler(Looper.getMainLooper())
    private val adapter get() = context.getSystemService(BluetoothManager::class.java)?.adapter
    private var phase = Phase.IDLE
    private var scanCallback: ScanCallback? = null
    private var gatt: BluetoothGatt? = null
    private var attempt: Vehicle? = null
    private var crypto: Enc2.Crypto? = null
    private var assembler = Enc2.Assembler()
    private var write: BluetoothGattCharacteristic? = null
    private var writeLimit = DEFAULT_MTU - ATT_HEADER
    private var sending = false
    private val outgoing = ArrayDeque<ByteArray>()
    private var authParam = ByteArray(0)
    private var serial = ByteArray(0)
    private var pendingPassword: ByteArray? = null
    private var readyUntil = 0L
    private var probes = 0
    private var recoveries = 0
    private var task: Runnable? = null
    private var writeTimer: Runnable? = null
    private val evidence = LinkedHashMap<String, Evidence>()

    private class Evidence(
        var name: String?,
        var serialLength: Int?,
        var version: Int,
        var connectable: Boolean,
        var rssi: Int,
    )

    // ---------- 扫描 ----------

    fun scan() {
        if (phase != Phase.IDLE && phase != Phase.SCAN) return
        if (!ready(scan = true)) return
        cancelTask()
        evidence.clear()
        val callback = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                main.post { if (scanCallback === this) consume(result) }
            }

            override fun onScanFailed(errorCode: Int) {
                main.post {
                    if (scanCallback !== this) return@post
                    scanCallback = null
                    phase = Phase.IDLE
                    listener.onStatus("蓝牙扫描失败（$errorCode）")
                }
            }
        }
        scanCallback = callback
        phase = Phase.SCAN
        listener.onStatus("正在扫描九号车辆…")
        try {
            adapter?.bluetoothLeScanner?.startScan(callback) ?: throw IllegalStateException("扫描器不可用")
        } catch (e: Exception) {
            scanCallback = null
            phase = Phase.IDLE
            listener.onStatus("无法开始扫描：${e.message}")
            return
        }
        later(12_000) {
            if (phase == Phase.SCAN) {
                stopScan()
                phase = Phase.IDLE
                listener.onStatus("扫描已停止，点击列表选择车辆")
            }
        }
    }

    private fun consume(result: ScanResult) {
        val record = result.scanRecord ?: return
        val address = result.device.address
        if (address !in evidence && evidence.size >= 150) return
        val old = evidence[address]
        val name = record.deviceName?.takeIf { it.isNotBlank() } ?: old?.name
        var version = old?.version ?: -1
        var serialLength = old?.serialLength
        for (company in Adv.COMPANIES) {
            val data = record.getManufacturerSpecificData(company) ?: continue
            val parsed = Adv.parse(company, data) ?: continue
            version = parsed.version
            serialLength = if (parsed.serialLength > 0) parsed.serialLength else (serialLength ?: 0)
            break
        }
        val connectable = result.isConnectable || (old?.connectable ?: false)
        val rssi = maxOf(result.rssi, old?.rssi ?: Int.MIN_VALUE)
        evidence[address] = Evidence(name, serialLength, version, connectable, rssi)
        val devices = evidence.entries.mapNotNull { (addr, e) ->
            if (e.name == null || e.serialLength == null || !e.connectable) null
            else Vehicle(addr, e.name!!, e.serialLength!!, e.version, e.rssi)
        }.sortedByDescending { it.rssi }
        listener.onDevices(devices)
    }

    fun stopScan() {
        val previous = scanCallback ?: return
        scanCallback = null
        runCatching { adapter?.bluetoothLeScanner?.stopScan(previous) }
    }

    // ---------- 连接与操作 ----------

    fun connect(vehicle: Vehicle) {
        if (phase != Phase.IDLE && phase != Phase.SCAN) return
        if (!ready(scan = false)) return
        stopScan()
        attempt = vehicle
        recoveries = 0
        pendingPassword?.fill(0)
        pendingPassword = null
        openLink(vehicle)
    }

    private fun openLink(vehicle: Vehicle) {
        closeLink()
        assembler = Enc2.Assembler()
        authParam = ByteArray(0)
        serial = ByteArray(0)
        readyUntil = 0
        probes = 0
        phase = Phase.CONNECT
        listener.onStatus("正在连接 ${vehicle.name}…")
        try {
            crypto = Enc2.Crypto(vehicle.name)
            val device = adapter?.getRemoteDevice(vehicle.address) ?: throw IllegalStateException("蓝牙不可用")
            gatt = device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE)
        } catch (e: Exception) {
            fail("无法连接车辆蓝牙：${e.message}")
            return
        }
        later(20_000) {
            if (phase == Phase.CONNECT) fail("车辆蓝牙连接超时")
        }
    }

    /** 读取认证参数（连接成功后自动调用，也可手动重读）。 */
    fun readParams() {
        if (phase != Phase.READY) return
        listener.onStatus("正在读取车辆认证参数（0x5B）…")
        handshake(Enc2.DST_AUTH, Enc2.CMD_READ_PARAM, byteArrayOf(), 3, 2_000) {
            fail("读取认证参数超时")
        }
    }

    /** 用已有密码做 0x5D 认证。32 位 hex（16 字节）或 64 位 hex（32 字节）均可。 */
    fun verify(passwordHex: String) {
        if (phase != Phase.READY) {
            listener.onStatus("请先连接车辆并读取认证参数")
            return
        }
        val password = try {
            Enc2.hexBytes(passwordHex)
        } catch (e: Exception) {
            listener.onStatus("密码格式错误：${e.message}")
            return
        }
        pendingPassword = password
        crypto?.upgradeKey(password)
        phase = Phase.VERIFY
        listener.onStatus("正在用该密码认证（0x5D）…")
        handshake(Enc2.DST_AUTH, Enc2.CMD_AUTH, serial, 3, 2_000) {
            restoreAfterVerify()
            listener.onVerifyResult(false, "认证超时——密码不对，或车辆不走 Enc2")
        }
    }

    /** 配对：下发新密码，等车机就绪后按 P 键。密码 16 或 32 字节。 */
    fun pair(password: ByteArray) {
        if (phase != Phase.READY) {
            listener.onStatus("请先连接车辆并读取认证参数")
            return
        }
        if (password.size != 16 && password.size != 32) {
            listener.onStatus("密码长度必须是 16 或 32 字节")
            return
        }
        pendingPassword = password.copyOf()
        recoveries = 0
        readyUntil = 0
        probes = 0
        phase = Phase.PAIR
        listener.onStatus("正在等待车机进入配对状态，请先不要按 P 键")
        pairProbe()
    }

    fun disconnect(reason: String) {
        if (phase == Phase.IDLE) return
        closeLink()
        phase = Phase.IDLE
        listener.onStatus(reason)
        listener.onDisconnected(reason)
    }

    private fun pairProbe() {
        if (phase != Phase.PAIR) return
        if (readyUntil == 0L && probes++ >= 8) {
            recover()
            return
        }
        if (readyUntil != 0L && SystemClock.elapsedRealtime() >= readyUntil) {
            fail("等待 P 键确认超时，请重新配对")
            return
        }
        val password = pendingPassword ?: return
        if (sending || outgoing.isNotEmpty()) {
            later(1_000) { pairProbe() }
            return
        }
        if (!send(Enc2.DST_AUTH, Enc2.CMD_SET_PWD, payload = password)) return
        later(1_000) { pairProbe() }
    }

    private fun authenticatePair() {
        val password = pendingPassword ?: return
        cancelTask() // 终止 pairProbe 轮询链
        crypto?.upgradeKey(password)
        phase = Phase.PAIR_AUTH
        listener.onStatus("车辆已确认 P 键，正在用新密码认证（0x5D）…")
        handshake(Enc2.DST_AUTH, Enc2.CMD_AUTH, serial, 3, 2_000) {
            fail("车辆密钥认证超时，请重新配对")
        }
    }

    /** 配对等待中解密失败等场景：重连再试（最多 2 次）。 */
    private fun recover() {
        val vehicle = attempt ?: return
        if (recoveries++ >= 2) {
            fail("车辆未进入配对状态，请重试并等待 P 键提示")
            return
        }
        closeLink()
        phase = Phase.IDLE
        listener.onStatus("正在重新连接车辆，请先不要按 P 键…")
        later(1_500) { if (phase == Phase.IDLE) openLink(vehicle) }
    }

    // ---------- 帧处理 ----------

    private fun received(bytes: ByteArray) {
        assembler.append(bytes) { wire ->
            val decoder = crypto ?: return@append
            val frame = try {
                decoder.decode(wire)
            } catch (e: Enc2.Stale) {
                return@append
            } catch (e: Exception) {
                onDecodeFailure(e)
                return@append
            }
            listener.onLog("↓ ${frameBrief(frame)}")
            handle(frame)
        }
    }

    private fun onDecodeFailure(e: Exception) {
        when {
            phase == Phase.PAIR && readyUntil == 0L -> {
                listener.onLog("配对等待中解密失败：${e.message}，重连恢复")
                recover()
            }
            phase == Phase.PAIR_AUTH -> fail("车辆未接受新密码（${e.message}），请重试配对")
            phase == Phase.VERIFY -> {
                restoreAfterVerify()
                listener.onVerifyResult(false, "帧认证失败（${e.message}）——密码不对，或车辆不走 Enc2")
            }
            else -> listener.onLog("忽略一帧无法解密的通知：${e.message}")
        }
    }

    private fun handle(frame: Enc2.Frame) {
        if (frame.dst != 0x3e || frame.src != Enc2.DST_AUTH) return
        when {
            phase == Phase.READY && frame.cmd == Enc2.CMD_READ_PARAM -> onParams(frame)
            phase == Phase.VERIFY && frame.cmd == Enc2.CMD_AUTH -> {
                val valid = frame.idx == 1
                restoreAfterVerify()
                listener.onVerifyResult(valid, if (valid) "密码有效（idx=1）" else "协议通但密码不对（idx=0）")
                if (valid) deliver(fromPairing = false)
            }
            phase == Phase.PAIR && frame.cmd == Enc2.CMD_SET_PWD && frame.idx == 0 && readyUntil == 0L -> {
                readyUntil = SystemClock.elapsedRealtime() + 60_000
                listener.onPairNeedButton()
                listener.onStatus("车机已就绪，请现在短按一下车上的 P 键（60 秒内）")
            }
            phase == Phase.PAIR && frame.cmd == Enc2.CMD_SET_PWD && frame.idx == 1 -> authenticatePair()
            phase == Phase.PAIR_AUTH && frame.cmd == Enc2.CMD_AUTH -> {
                if (frame.idx == 1) deliver(fromPairing = true)
                else fail("车辆未接受新密码（idx=${frame.idx}），请重试配对")
            }
        }
    }

    private fun onParams(frame: Enc2.Frame) {
        if (frame.payload.size < 16) {
            fail("认证参数太短")
            return
        }
        authParam = frame.payload.copyOf(16)
        val remaining = frame.payload.size - 16
        val advertised = attempt?.serialLength ?: 0
        val length = if (advertised in 1..remaining) advertised else remaining
        if (length !in 1..64) {
            fail("车辆返回的认证参数长度无效")
            return
        }
        serial = frame.payload.copyOfRange(16, 16 + length)
        // 响应已配对：终止在途的 0x5B 重试链，否则补发帧会与刚重置的 tx/rx 序号冲突。
        cancelTask()
        crypto?.startSession(authParam)
        listener.onParams(Enc2.hex(authParam), Enc2.hex(serial))
        if (pendingPassword != null) {
            // 配对中因解密失败等触发的重连：重新读参后自动继续配对，无需用户再点。
            readyUntil = 0
            probes = 0
            phase = Phase.PAIR
            listener.onStatus("重新连接成功，继续等待配对，请先不要按 P 键")
            pairProbe()
        } else {
            listener.onStatus("认证参数已读取，可验证密码或配对")
        }
    }

    private fun restoreAfterVerify() {
        cancelTask() // 终止在途的 0x5D 验证重试链
        crypto?.sessionKey()
        if (phase == Phase.VERIFY) phase = Phase.READY
    }

    private fun deliver(fromPairing: Boolean) {
        cancelTask() // 终止在途握手重试（验证成功路径不清任务槽会导致重复认证帧）
        val password = pendingPassword
        val vehicle = attempt
        if (password == null || vehicle == null) {
            fail("内部状态错误")
            return
        }
        val credential = Credential(
            snHex = Enc2.hex(serial),
            pwdHex = Enc2.hex(password),
            btName = vehicle.name,
            authParamHex = Enc2.hex(authParam),
            advVersion = vehicle.version,
        )
        listener.onStatus(if (fromPairing) "配对成功，凭证已生成" else "密码验证通过，凭证已生成")
        listener.onCredential(credential, fromPairing)
        if (fromPairing) later(600) { disconnect("配对完成，已断开车辆蓝牙") }
    }

    // ---------- GATT 回调 ----------

    private val callback = object : BluetoothGattCallback() {

        override fun onConnectionStateChange(link: BluetoothGatt, status: Int, newState: Int) {
            main.post { guard(link) {
                if (status == BluetoothGatt.GATT_SUCCESS && newState == BluetoothProfile.STATE_CONNECTED) {
                    if (phase != Phase.CONNECT) return@guard
                    phase = Phase.MTU
                    listener.onStatus("车辆蓝牙已连接，正在协商数据包大小…")
                    if (!link.requestMtu(REQUESTED_MTU)) fail("无法发起 MTU 协商")
                    else later(8_000) { if (phase == Phase.MTU) fail("车辆蓝牙 MTU 协商超时") }
                } else {
                    val connecting = phase in listOf(Phase.CONNECT, Phase.MTU, Phase.DISCOVER)
                    if (connecting && pendingPassword != null && recoveries < 2) recover()
                    else fail("车辆蓝牙连接已断开（status=$status）")
                }
            } }
        }

        override fun onMtuChanged(link: BluetoothGatt, mtu: Int, status: Int) {
            main.post { guard(link) {
                if (phase != Phase.MTU) return@guard
                if (status != BluetoothGatt.GATT_SUCCESS || mtu < MIN_MTU) {
                    fail("MTU 协商失败（认证需要至少 $MIN_MTU 字节，实际 MTU=$mtu，状态=$status）")
                    return@guard
                }
                writeLimit = minOf(mtu - ATT_HEADER, MAX_ATTR)
                phase = Phase.DISCOVER
                listener.onStatus("已协商 MTU=$mtu，正在查找车辆服务…")
                if (!link.discoverServices()) fail("无法发现车辆蓝牙服务")
                else later(12_000) { if (phase == Phase.DISCOVER) fail("车辆蓝牙服务发现或通知订阅超时") }
            } }
        }

        override fun onServicesDiscovered(link: BluetoothGatt, status: Int) {
            main.post { guard(link) {
                if (phase != Phase.DISCOVER) return@guard
                val service = link.getService(SERVICE)
                val writer = service?.getCharacteristic(WRITE)
                val notifier = service?.getCharacteristic(NOTIFY)
                val descriptor = notifier?.getDescriptor(CCCD)
                if (status != BluetoothGatt.GATT_SUCCESS || writer == null || notifier == null ||
                    descriptor == null || writer.properties and (
                        BluetoothGattCharacteristic.PROPERTY_WRITE or
                            BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE
                        ) == 0 ||
                    !link.setCharacteristicNotification(notifier, true)
                ) {
                    fail("车辆指令或通知通道不可用")
                    return@guard
                }
                write = writer
                val value = if (notifier.properties and BluetoothGattCharacteristic.PROPERTY_NOTIFY != 0)
                    BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                else BluetoothGattDescriptor.ENABLE_INDICATION_VALUE
                val accepted = if (Build.VERSION.SDK_INT >= 33)
                    link.writeDescriptor(descriptor, value) == BluetoothStatusCodes.SUCCESS
                else {
                    @Suppress("DEPRECATION")
                    descriptor.value = value
                    @Suppress("DEPRECATION")
                    link.writeDescriptor(descriptor)
                }
                if (!accepted) fail("无法订阅车辆通知")
            } }
        }

        override fun onDescriptorWrite(link: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            main.post { guard(link) {
                if (phase != Phase.DISCOVER || descriptor.uuid != CCCD) return@guard
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    fail("车辆拒绝订阅蓝牙通知")
                    return@guard
                }
                phase = Phase.READY
                listener.onConnected(attempt?.name ?: "车辆")
                readParams()
            } }
        }

        override fun onCharacteristicChanged(link: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray) {
            if (characteristic.uuid == NOTIFY) main.post { guard(link) { received(value.copyOf()) } }
        }

        @Deprecated("Deprecated in Java")
        @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
        override fun onCharacteristicChanged(link: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            if (Build.VERSION.SDK_INT < 33 && characteristic.uuid == NOTIFY) {
                characteristic.value?.let { value ->
                    main.post { guard(link) { received(value.copyOf()) } }
                }
            }
        }

        override fun onCharacteristicWrite(link: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            main.post { guard(link) {
                if (characteristic.uuid != WRITE || !sending) return@guard
                cancelWriteTimer()
                sending = false
                if (status != BluetoothGatt.GATT_SUCCESS) fail("车辆蓝牙写入失败（$status）")
                else pump()
            } }
        }
    }

    private inline fun guard(link: BluetoothGatt, block: () -> Unit) {
        if (gatt !== link) return
        try {
            block()
        } catch (e: SecurityException) {
            fail("车辆蓝牙权限已撤销")
        }
    }

    // ---------- 发送 ----------

    private fun send(dst: Int, cmd: Int, idx: Int = 0, payload: ByteArray = byteArrayOf()): Boolean {
        val encoder = crypto ?: return false
        return try {
            val packet = encoder.encode(dst, cmd, idx, payload)
            val fragments = (packet.size + writeLimit - 1) / writeLimit
            check(outgoing.size + fragments <= 16) { "发送队列已满" }
            var offset = 0
            while (offset < packet.size) {
                outgoing.add(packet.copyOfRange(offset, minOf(offset + writeLimit, packet.size)))
                offset += writeLimit
            }
            listener.onLog("↑ dst=%02x cmd=%02x idx=%02x len=%d".format(dst, cmd, idx, payload.size))
            pump()
            gatt != null
        } catch (e: Exception) {
            fail("车辆蓝牙指令发送失败：${e.message}")
            false
        }
    }

    @Suppress("DEPRECATION")
    private fun pump() {
        if (sending) return
        val link = gatt ?: return
        val writer = write ?: run { fail("车辆指令通道尚未就绪"); return }
        val packet = outgoing.peek() ?: return
        val type = if (writer.properties and BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE != 0)
            BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
        else BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        val accepted = if (Build.VERSION.SDK_INT >= 33)
            link.writeCharacteristic(writer, packet, type) == BluetoothStatusCodes.SUCCESS
        else {
            writer.writeType = type
            writer.value = packet
            link.writeCharacteristic(writer)
        }
        if (!accepted) {
            fail("车辆蓝牙写入未提交")
            return
        }
        outgoing.removeFirst()
        sending = true
        writeTimer = Runnable { fail("车辆蓝牙写入超时") }.also { main.postDelayed(it, 2_000) }
    }

    /** 通用握手：等发送空闲后发出，超时未回则按剩余次数重试。 */
    private fun handshake(dst: Int, cmd: Int, payload: ByteArray, retries: Int, delayMs: Long, onTimeout: () -> Unit) {
        if (retries == 0) {
            onTimeout()
            return
        }
        if (sending || outgoing.isNotEmpty()) {
            later(delayMs) { handshake(dst, cmd, payload, retries, delayMs, onTimeout) }
            return
        }
        if (!send(dst, cmd, payload = payload)) return
        later(delayMs) { handshake(dst, cmd, payload, retries - 1, delayMs, onTimeout) }
    }

    // ---------- 生命周期与工具 ----------

    private fun fail(message: String) {
        closeLink()
        phase = Phase.IDLE
        pendingPassword?.fill(0)
        pendingPassword = null
        listener.onStatus(message)
        listener.onDisconnected(message)
    }

    private fun closeLink() {
        cancelTask()
        cancelWriteTimer()
        val previous = gatt
        gatt = null
        runCatching { previous?.disconnect() }
        runCatching { previous?.close() }
        write = null
        writeLimit = DEFAULT_MTU - ATT_HEADER
        sending = false
        outgoing.clear()
        crypto = null
    }

    private fun later(delayMs: Long, action: () -> Unit) {
        cancelTask()
        task = Runnable(action).also { main.postDelayed(it, delayMs) }
    }

    private fun cancelTask() {
        task?.let(main::removeCallbacks)
        task = null
    }

    private fun cancelWriteTimer() {
        writeTimer?.let(main::removeCallbacks)
        writeTimer = null
    }

    private fun ready(scan: Boolean): Boolean {
        val missing = permissions(scan).filter { context.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isNotEmpty()) {
            listener.onStatus("请先授予九号车辆所需的蓝牙权限")
            return false
        }
        if (adapter?.isEnabled != true) {
            listener.onStatus("请先开启手机蓝牙")
            return false
        }
        return true
    }

    private fun frameBrief(frame: Enc2.Frame): String =
        "src=%02x dst=%02x cmd=%02x idx=%02x len=%d".format(
            frame.src, frame.dst, frame.cmd, frame.idx, frame.payload.size,
        )

    companion object {
        private val SERVICE = UUID.fromString("6e400001-b5a3-f393-e0a9-e50e24dcca9e")
        private val WRITE = UUID.fromString("6e400002-b5a3-f393-e0a9-e50e24dcca9e")
        private val NOTIFY = UUID.fromString("6e400003-b5a3-f393-e0a9-e50e24dcca9e")
        private val CCCD = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        private const val REQUESTED_MTU = 247
        private const val DEFAULT_MTU = 23
        private const val ATT_HEADER = 3
        private const val MAX_ATTR = 512
        private const val MIN_MTU = 46

        fun permissions(scan: Boolean): Array<String> = when {
            Build.VERSION.SDK_INT >= 31 ->
                if (scan) arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
                else arrayOf(Manifest.permission.BLUETOOTH_CONNECT)
            scan -> arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
            else -> emptyArray()
        }

        fun randomPassword(bytes: Int): ByteArray = ByteArray(bytes).also { SecureRandom().nextBytes(it) }

        /** 便于排查：把关键状态写入 logcat。 */
        fun log(line: String) = Log.i("NinebotKeyDroid", line)
    }
}
