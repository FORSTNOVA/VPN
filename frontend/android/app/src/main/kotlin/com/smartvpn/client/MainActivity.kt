package com.smartvpn.client

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import com.google.zxing.client.android.Intents
import com.journeyapps.barcodescanner.ScanOptions

/**
 * The window's side of the host.
 *
 * On Windows the window starts a service process and reads its address from the
 * service's own output. Here there is no second process to start: this starts
 * the one Go library, asks the system for the tunnel when the user connects,
 * and answers the window either way. The two answers the window gets — the
 * service's address and whether the tunnel came up — are the only things it
 * cannot find out for itself.
 */
class MainActivity : FlutterActivity() {

    /** The window's request that is waiting for the system's consent. */
    private val backupFiles by lazy { BackupFiles(this) }
    private var pendingConnect: MethodChannel.Result? = null
    private var pendingScan: MethodChannel.Result? = null

    override fun configureFlutterEngine(engine: FlutterEngine) {
        super.configureFlutterEngine(engine)
        MethodChannel(engine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "parallelBuild" -> result.success(packageName == BackupFiles.PARALLEL)
                    "stabilityBrowser" -> try {
                        val uri = android.net.Uri.parse(call.arguments as String)
                        require(uri.scheme == "http" && uri.host == "127.0.0.1" &&
                            uri.port in 1024..65535 && uri.path.orEmpty().matches(Regex("/[0-9a-f]{48}")) &&
                            uri.query == null && uri.fragment == null && uri.userInfo == null)
                        startActivity(Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE))
                        result.success(true)
                    } catch (_: Exception) {
                        result.error("browser", "请先安装能打开本机测试页的浏览器", null)
                    }
                    "saveReplay", "saveEncryptedBackup", "openEncryptedBackup", "readDev50" ->
                        backupFiles.handle(call.method, call.arguments, result)
                    "privateTransfer" -> {
                        val flag = android.view.WindowManager.LayoutParams.FLAG_SECURE
                        if (call.arguments == true) window.addFlags(flag) else window.clearFlags(flag)
                        result.success(null)
                    }
                    "scanLink" -> {
                        if (pendingScan != null) {
                            result.error("scan_busy", "扫码正在进行", null)
                        } else {
                            val options = ScanOptions()
                                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                .setPrompt("将二维码对准扫描框")
                                .setBeepEnabled(false)
                                .addExtra(Intents.Scan.SHOW_MISSING_CAMERA_PERMISSION_DIALOG, false)
                            pendingScan = result
                            startActivityForResult(options.createScanIntent(this), REQUEST_SCAN)
                        }
                    }
                    "service" -> result.success(startService())
                    "connect" -> connect(result)
                    "systemOwnsVpn" -> result.success(CoreBridge.systemOwnsVpn())
                    "openVpnSettings" -> try {
                        startActivity(Intent(android.provider.Settings.ACTION_VPN_SETTINGS))
                        result.success(null)
                    } catch (_: android.content.ActivityNotFoundException) {
                        result.error("vpn_settings", "请在系统设置中打开 VPN 设置", null)
                    }
                    "listGames" -> listGames(result)
                    "openGitHubRelease" -> {
                        val url = android.net.Uri.parse("https://github.com/FORSTNOVA/VPN/releases/latest")
                        try {
                            startActivity(Intent(Intent.ACTION_VIEW, url))
                            result.success(null)
                        } catch (_: android.content.ActivityNotFoundException) {
                            result.error("no_browser", "没有找到可以打开 GitHub 的应用", null)
                        }
                    }
                    "openCfPanel" -> {
                        val url = android.net.Uri.parse(call.arguments as String)
                        if (url.scheme != "http" || url.host != "127.0.0.1" || url.port !in 1..65535 ||
                            url.path != "/" || url.userInfo != null || url.query != null ||
                            url.fragment?.matches(Regex("[A-Za-z0-9_-]{43}=")) != true) {
                            result.error("invalid_url", "无效的本机面板地址", null)
                        } else try {
                            startActivity(Intent(Intent.ACTION_VIEW, url))
                            result.success(null)
                        } catch (_: android.content.ActivityNotFoundException) {
                            result.error("no_browser", "没有可用的浏览器", null)
                        }
                    }
                    "disconnect" -> {
                        SmartVpnService.stop(this) { result.success(null) }.exceptionally { error ->
                            result.error("disconnect", error.message, null)
                            null
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }

    /**
     * startService brings the local service up and answers with its address as
     * a JSON bootstrap record — the same record the Windows service prints, so
     * the window has one shape to read. Calling it again answers with the same
     * address rather than starting a second service.
     */
    private fun startService(): String =
        CoreBridge.startConfigured(applicationContext)
            ?: JSONObject().put("error", "本地服务没有启动").toString()

    private fun listGames(result: MethodChannel.Result) {
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val apps = packageManager.queryIntentActivities(launcher, 0)
            .filter { it.activityInfo.packageName != packageName }
            .distinctBy { it.activityInfo.packageName }
            .map { it.loadLabel(packageManager).toString() to it.activityInfo.packageName }
            .sortedBy { it.first.lowercase() }
        if (apps.isEmpty()) {
            result.error("picker", "没有找到可启动的应用，可手动填写包名", null)
            return
        }
        result.success(apps.map { mapOf("label" to it.first, "package" to it.second) })
    }

    /**
     * connect asks for what this platform requires before a tunnel can exist:
     * the notification permission, so the connection is visible while it runs,
     * and then the user's authorisation of the VPN.
     */
    private fun connect(result: MethodChannel.Result) {
        if (pendingConnect != null) {
            result.error("busy", "上一次连接请求还没有结束", null)
            return
        }
        pendingConnect = result
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
            return
        }
        requestTunnel()
    }

    private fun requestTunnel() {
        // A non-null answer means the system wants the user's consent first, and
        // this activity is the only thing that can ask for it.
        val consent = VpnService.prepare(this)
        if (consent != null) {
            startActivityForResult(consent, REQUEST_VPN)
            return
        }
        openTunnel()
    }

    private fun openTunnel() {
        SmartVpnService.start(this) { established, message ->
            val answer = JSONObject().put("ok", established).put("message", message).toString()
            pendingConnect?.success(answer)
            pendingConnect = null
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == BackupFiles.REQUEST) {
            backupFiles.onResult(resultCode, data)
            return
        }
        if (requestCode == REQUEST_SCAN) {
            val result = pendingScan
            pendingScan = null
            val contents = data?.getStringExtra(Intents.Scan.RESULT)
            when {
                data?.getBooleanExtra(Intents.Scan.MISSING_CAMERA_PERMISSION, false) == true ->
                    result?.error("camera_permission", "请在系统设置中允许 SmartVPN 使用相机", null)
                resultCode == Activity.RESULT_CANCELED -> result?.success(null)
                resultCode == Activity.RESULT_OK && !contents.isNullOrBlank() -> result?.success(contents)
                else -> result?.error("invalid_scan", "未能读取二维码内容", null)
            }
            return
        }
        if (requestCode == REQUEST_VPN) {
            if (resultCode == Activity.RESULT_OK) {
                openTunnel()
            } else {
                failConnect("用户没有授权 VPN，连接已取消")
            }
            return
        }
        super.onActivityResult(requestCode, resultCode, data)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        if (requestCode == REQUEST_NOTIFICATIONS) {
            // The answer does not decide whether the tunnel can be built: a
            // notification that is not shown is a smaller problem than a
            // connection that is not made.
            requestTunnel()
            return
        }
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    }

    private fun failConnect(message: String) {
        pendingConnect?.success(JSONObject().put("ok", false).put("message", message).toString())
        pendingConnect = null
    }

    companion object {
        private const val CHANNEL = "smartvpn/host"
        private const val REQUEST_VPN = 1001
        private const val REQUEST_NOTIFICATIONS = 1002
        private const val REQUEST_SCAN = 1003
    }
}
