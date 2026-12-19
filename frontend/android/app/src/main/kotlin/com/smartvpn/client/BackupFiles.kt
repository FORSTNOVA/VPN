package com.smartvpn.client

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** App-private read-only migration. No path, package or command is accepted from Dart. */
internal class BackupFiles(private val activity: Activity) {
    private var pending: MethodChannel.Result? = null
    private var export: String? = null

    fun handle(method: String, value: Any?, result: MethodChannel.Result) {
        if (pending != null) {
            result.error("busy", "已有备份或迁移操作正在进行", null)
            return
        }
        pending = result
        if (method == "readDev50") {
            runAsync { readLegacy() }
            return
        }
        val replay = method == "saveReplay"
        val writing = method == "saveEncryptedBackup" || replay
        if (writing) {
            export = value as? String
            if (replay && (export?.startsWith("{") != true || export.orEmpty().length > 1024 * 1024)) {
                finish(null, "故障报告格式无效")
                return
            }
            if (!replay && export?.startsWith(HEADER) != true) {
                finish(null, "未收到加密备份")
                return
            }
        }
        try {
            val intent = Intent(if (writing) Intent.ACTION_CREATE_DOCUMENT else Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType(if (replay) "application/json" else if (writing) "application/octet-stream" else "*/*")
            if (replay) intent.putExtra(Intent.EXTRA_TITLE, "SmartVPN-diagnostics.json")
            else if (writing) intent.putExtra(Intent.EXTRA_TITLE, "SmartVPN-${System.currentTimeMillis()}.svpn")
            activity.startActivityForResult(intent, REQUEST)
        } catch (_: Exception) {
            finish(null, "无法打开系统文件选择器")
        }
    }

    fun onResult(code: Int, data: Intent?) {
        if (pending == null) return
        val uri = data?.data
        if (code != Activity.RESULT_OK || uri == null) {
            finish(null, null)
            return
        }
        if (uri.scheme != "content") {
            finish(null, "请选择系统文档提供的文件")
            return
        }
        val text = export
        runAsync {
            val resolver = activity.contentResolver
            if (text != null) {
                val bytes = text.toByteArray(Charsets.UTF_8)
                checkNotNull(resolver.openOutputStream(uri, "wt")).use {
                    it.write(bytes)
                    it.flush()
                }
                // Do not report success until the selected document can be read back.
                val verified = checkNotNull(resolver.openInputStream(uri)).use { it.bounded(MAX_FILE) }
                if (!verified.contentEquals(bytes)) error("文件写入后校验失败，请更换保存位置")
                true
            } else {
                val encoded = checkNotNull(resolver.openInputStream(uri)).use { it.bounded(MAX_FILE) }
                    .toString(Charsets.UTF_8).trim()
                if (!encoded.startsWith(HEADER)) error("请选择 SmartVPN 加密备份文件")
                encoded
            }
        }
    }

    private fun finish(value: Any?, error: String?) {
        val result = pending
        pending = null
        export = null
        if (error != null) result?.error("backup", error, null) else result?.success(value)
    }

    private fun runAsync(work: () -> Any) {
        thread(name = "SmartVPN configuration transfer") {
            try {
                val output = work()
                activity.runOnUiThread { finish(output, null) }
            } catch (failure: Exception) {
                val detail = if (failure is IllegalStateException && failure.message in messages)
                    failure.message else null
                activity.runOnUiThread { finish(null, detail ?: "文件读写失败，请检查权限、空间或 Root 授权") }
            }
        }
    }

    private fun InputStream.bounded(max: Int): ByteArray {
        val output = ByteArrayOutputStream()
        val buf = ByteArray(32768)
        while (true) {
            val n = read(buf)
            if (n < 0) break
            if (output.size() + n > max) error("文件超过容量上限")
            output.write(buf, 0, n)
        }
        return output.toByteArray()
    }

    @Suppress("DEPRECATION")
    private fun readLegacy(): String {
        if (activity.packageName != PARALLEL) error("仅并行版可读取 dev.50")
        val current = Build.VERSION.SDK_INT >= 28
        val info = try {
            activity.packageManager.getPackageInfo(OLD, if (current)
                PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES)
        } catch (_: PackageManager.NameNotFoundException) {
            error("未找到当前用户安装的 SmartVPN dev.50")
        }
        val certs = if (current) info.signingInfo?.apkContentsSigners else info.signatures
        val signed = certs?.singleOrNull()?.toByteArray()
        if (info.versionCode != 109 || info.versionName != "0.5.4-dev.50" || signed == null ||
            MessageDigest.getInstance("SHA-256").digest(signed).joinToString("") { "%02x".format(it) } != OLD_CERT) {
            error("旧版版本或证书不匹配，未申请 Root")
        }
        val dir = info.applicationInfo?.dataDir.orEmpty()
        val user = activity.applicationInfo.dataDir.substringBeforeLast('/')
        if (dir != "$user/$OLD" || !Regex("/data/(user/[0-9]+|data)/com\\.smartvpn\\.client").matches(dir))
            error("旧应用数据目录无效")
        val base = "$dir/files/SmartVPN"
        val path = "$base/rust_host_state.json"
        // Only a fixed regular file under the verified app's own directory.
        val command = "test ! -L '$dir' && test ! -L '$dir/files' && test ! -L '$base' && " +
            "test ! -L '$path' && test -f '$path' && /system/bin/head -c 25165825 '$path'"
        val process = try {
            ProcessBuilder("su", "-c", command)
                .redirectError(java.io.File("/dev/null")).start()
        } catch (_: IOException) {
            error(ROOT_UNAVAILABLE)
        } catch (_: SecurityException) {
            error(ROOT_UNAVAILABLE)
        }
        try {
            process.outputStream.close()
            val read = FutureTask { process.inputStream.use { it.bounded(24 * 1024 * 1024) } }
            thread(name = "Read dev.50 configuration", isDaemon = true) { read.run() }
            if (!process.waitFor(50, TimeUnit.SECONDS)) error("Root 授权超时，请重试")
            if (process.exitValue() != 0) error("未获 Root 授权或旧配置不可读，旧版未改动")
            val bytes = read.get(3, TimeUnit.SECONDS)
            if (bytes.isEmpty()) error("旧版没有可读取的配置")
            return try { bytes.toString(Charsets.UTF_8) } finally { bytes.fill(0) }
        } finally {
            process.destroy()
        }
    }

    companion object {
        const val REQUEST = 1074
        const val PARALLEL = "com.smartvpn.client.parallel"
        const val OLD = "com.smartvpn.client"
        const val OLD_CERT = "6b1f5a9eb54a297b5f0074969696b4d4ead62e41e63ca61b5217b873e60ed061"
        const val HEADER = "SmartVPN-Backup-1."
        const val MAX_FILE = 40 * 1024 * 1024
        private const val ROOT_UNAVAILABLE = "系统未提供可用的 Root 授权，请检查并行版权限。旧版未改动"
        private val messages = setOf(ROOT_UNAVAILABLE, "仅并行版可读取 dev.50", "未找到当前用户安装的 SmartVPN dev.50",
            "旧版版本或证书不匹配，未申请 Root", "旧应用数据目录无效", "Root 授权超时，请重试",
            "未获 Root 授权或旧配置不可读，旧版未改动", "旧版没有可读取的配置",
            "文件写入后校验失败，请更换保存位置", "请选择 SmartVPN 加密备份文件", "文件超过容量上限")
    }
}
