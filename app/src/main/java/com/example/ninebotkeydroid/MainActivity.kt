package com.example.ninebotkeydroid

import android.annotation.SuppressLint
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.ListView
import android.widget.RadioButton
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import org.json.JSONObject

/**
 * 九号车蓝牙凭证取证（NinebotKey 的安卓等价物）：
 * 扫车 → 读认证参数(0x5B) → 验证已有密码 或 配对生成新密码（按车上 P 键）→ 导出凭证 JSON。
 * 密码由本机随机生成（SecureRandom），不经过任何服务器。
 */
class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var info: TextView
    private lateinit var credential: TextView
    private lateinit var log: TextView
    private lateinit var pwdInput: EditText
    private lateinit var rad32: RadioButton
    private lateinit var rad16: RadioButton

    private var deviceAdapter: ArrayAdapter<Vehicle>? = null
    private var currentName = ""
    private var lastJson = ""
    private var pendingAfterPermission: (() -> Unit)? = null
    private val logLines = ArrayDeque<String>()

    private val stamp: String
        get() = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())

    private val link by lazy {
        VehicleLink(this, object : VehicleLink.Listener {
            override fun onLog(line: String) = appendLog(line)

            override fun onStatus(text: String) = runOnUiThread { status.text = text }

            override fun onDevices(devices: List<Vehicle>) = runOnUiThread {
                deviceAdapter?.clear()
                deviceAdapter?.addAll(devices)
            }

            override fun onConnected(name: String) = runOnUiThread {
                currentName = name
                appendLog("已连接 $name，自动读取认证参数")
            }

            override fun onParams(authParamHex: String, snHex: String) = runOnUiThread {
                info.text = "蓝牙名: $currentName\nauthParam: $authParamHex\nSN: $snHex"
            }

            override fun onVerifyResult(valid: Boolean, detail: String) = runOnUiThread {
                appendLog(if (valid) "✅ $detail" else "❌ $detail")
            }

            override fun onPairNeedButton() = runOnUiThread {
                Toast.makeText(this@MainActivity, "请在车上短按一下 P 键", Toast.LENGTH_LONG).show()
            }

            override fun onCredential(credential: Credential, fromPairing: Boolean) = runOnUiThread {
                persist(credential)
            }

            override fun onDisconnected(message: String) = runOnUiThread { appendLog("— $message") }
        })
    }

    @SuppressLint("MissingPermission")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)
        info = findViewById(R.id.info)
        credential = findViewById(R.id.credential)
        log = findViewById(R.id.log)
        pwdInput = findViewById(R.id.pwdInput)
        rad32 = findViewById(R.id.rad32)
        rad16 = findViewById(R.id.rad16)

        val list = findViewById<ListView>(R.id.devices)
        deviceAdapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, mutableListOf())
        list.adapter = deviceAdapter
        list.setOnItemClickListener { _, _, position, _ ->
            deviceAdapter?.getItem(position)?.let { vehicle ->
                withPermission { link.connect(vehicle) }
            }
        }
        findViewById<Button>(R.id.btnScan).setOnClickListener { withPermission { link.scan() } }
        findViewById<Button>(R.id.btnVerify).setOnClickListener { link.verify(pwdInput.text.toString()) }
        findViewById<Button>(R.id.btnPair).setOnClickListener {
            val bytes = if (rad16.isChecked) 16 else 32
            val password = VehicleLink.randomPassword(bytes)
            pwdInput.setText(Enc2.hex(password))
            withPermission { link.pair(password) }
        }
        findViewById<Button>(R.id.btnCopy).setOnClickListener { copy() }
        findViewById<Button>(R.id.btnShare).setOnClickListener { share() }
        appendLog("提示：0x5C 会覆盖车端密码，配对成功后官方 App 需重新配对才能恢复。")
    }

    override fun onDestroy() {
        super.onDestroy()
        link.disconnect("页面关闭")
    }

    private fun withPermission(action: () -> Unit) {
        val needed = (VehicleLink.permissions(scan = true) + VehicleLink.permissions(scan = false)).distinct()
        val missing = needed.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isEmpty()) {
            action()
            return
        }
        pendingAfterPermission = action
        requestPermissions(missing.toTypedArray(), 1)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != 1) return
        if (grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) {
            pendingAfterPermission?.invoke()
        } else {
            status.text = "权限被拒绝，无法使用蓝牙取证"
        }
        pendingAfterPermission = null
    }

    private fun appendLog(line: String) = runOnUiThread {
        logLines.addLast("${SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())} $line")
        while (logLines.size > 400) logLines.removeFirst()
        log.text = logLines.joinToString("\n")
        VehicleLink.log(line)
    }

    // ---------- 凭证导出 ----------

    private fun buildJson(c: Credential): String = JSONObject().apply {
        put("sn", c.snHex)
        put("pwd", c.pwdHex)
        put("bt_name", c.btName)
        put("auth_param", c.authParamHex)
        put("adv_version", c.advVersion)
        put("created_at", stamp)
        put("tool", "NinebotKeyDroid")
    }.toString(2)

    private fun persist(c: Credential) {
        lastJson = buildJson(c)
        credential.text = "SN: ${c.snHex}\n密码: ${c.pwdHex}\n蓝牙名: ${c.btName}\n\n$lastJson"
        try {
            val dir = getExternalFilesDir(null) ?: return
            File(dir, "ninebot_credentials.jsonl").appendText(lastJson.replace("\n", " ") + "\n")
            appendLog("凭证已追加到 ninebot_credentials.jsonl")
        } catch (e: Exception) {
            appendLog("凭证写文件失败：${e.message}")
        }
    }

    private fun copy() {
        if (lastJson.isEmpty()) {
            Toast.makeText(this, "还没有凭证", Toast.LENGTH_SHORT).show()
            return
        }
        getSystemService(ClipboardManager::class.java).setPrimaryClip(
            ClipData.newPlainText("ninebot credential", lastJson)
        )
        Toast.makeText(this, "已复制", Toast.LENGTH_SHORT).show()
    }

    private fun share() {
        if (lastJson.isEmpty()) {
            Toast.makeText(this, "还没有凭证", Toast.LENGTH_SHORT).show()
            return
        }
        startActivity(Intent.createChooser(
            Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_TEXT, lastJson)
                putExtra(Intent.EXTRA_TITLE, "九号车凭证")
            }, "分享凭证"
        ))
    }
}
