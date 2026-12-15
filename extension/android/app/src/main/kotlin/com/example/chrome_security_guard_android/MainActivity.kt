
package com.example.chrome_security_guard_android

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private val channel = "chrome_security_guard/apps"

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channel)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "getInstalledApps" -> {
                        try {
                            val pm = packageManager
                            val apps = if (Build.VERSION.SDK_INT >= 33) {
                                pm.getInstalledApplications(
                                    PackageManager.ApplicationInfoFlags.of(0)
                                )
                            } else {
                                @Suppress("DEPRECATION")
                                pm.getInstalledApplications(0)
                            }

                            val data = apps.map { app ->
                                mapOf(
                                    "name" to pm.getApplicationLabel(app).toString(),
                                    "packageName" to app.packageName,
                                    "isSystem" to (
                                        app.flags and ApplicationInfo.FLAG_SYSTEM != 0
                                    )
                                )
                            }.sortedBy { it["name"].toString().lowercase() }

                            result.success(data)
                        } catch (e: Exception) {
                            result.error("APP_SCAN_ERROR", e.message, null)
                        }
                    }

                    "openAppSettings" -> {
                        val packageName = call.argument<String>("packageName")
                        if (packageName == null) {
                            result.error("INVALID_PACKAGE", "Package missing", null)
                        } else {
                            val intent = Intent(
                                android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                android.net.Uri.parse("package:$packageName")
                            )
                            startActivity(intent)
                            result.success(true)
                        }
                    }

                    else -> result.notImplemented()
                }
            }
    }
}
