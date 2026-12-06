package app.fluxshare.android.diagnostics

import android.app.ActivityManager
import android.content.Context
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Debug
import android.os.PowerManager
import java.util.Locale

/**
 * Best-effort device health figures for the diagnostic log.
 *
 * Every getter is wrapped in its own `try`/`catch` and returns `n/a` instead of
 * throwing: a diagnostics line must never break a transfer, and several of these
 * APIs are optional on budget devices or restricted by the platform. Nothing
 * here reads the SSID, the BSSID or any location-gated value, so the log holds
 * no network identifiers.
 */
internal object DeviceFacts {

    private const val MEBIBYTE = 1024.0 * 1024.0

    /** `avail 1234/3800 MiB (low false, threshold 300 MiB)`. */
    fun memory(context: Context): String = try {
        val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val info = ActivityManager.MemoryInfo()
        manager.getMemoryInfo(info)
        String.format(
            Locale.US,
            "avail %.0f/%.0f MiB (low %s, threshold %.0f MiB)",
            info.availMem / MEBIBYTE,
            info.totalMem / MEBIBYTE,
            info.lowMemory.toString(),
            info.threshold / MEBIBYTE,
        )
    } catch (e: Exception) {
        "n/a"
    }

    /** `gc 42 runs/1200 ms`, both figures from ART's runtime statistics. */
    fun gc(): String {
        val runs = runtimeStatAsLong("art.gc.gc-count")
        val timeMillis = runtimeStatAsLong("art.gc.gc-time")
        return "gc $runs runs/$timeMillis ms"
    }

    private fun runtimeStatAsLong(name: String): String = try {
        // Debug.getRuntimeStat() is "String!" and returns null for unknown keys.
        Debug.getRuntimeStat(name)?.trim()?.toLongOrNull()?.toString() ?: "n/a"
    } catch (e: Exception) {
        "n/a"
    }

    /** `power save false, thermal NONE`. */
    fun power(context: Context): String = try {
        val manager = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        val thermal = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            thermalName(manager.currentThermalStatus)
        } else {
            "n/a"
        }
        "power save ${manager.isPowerSaveMode}, thermal $thermal"
    } catch (e: Exception) {
        "n/a"
    }

    private fun thermalName(status: Int): String = when (status) {
        PowerManager.THERMAL_STATUS_NONE -> "none"
        PowerManager.THERMAL_STATUS_LIGHT -> "light"
        PowerManager.THERMAL_STATUS_MODERATE -> "moderate"
        PowerManager.THERMAL_STATUS_SEVERE -> "severe"
        PowerManager.THERMAL_STATUS_CRITICAL -> "critical"
        PowerManager.THERMAL_STATUS_EMERGENCY -> "emergency"
        PowerManager.THERMAL_STATUS_SHUTDOWN -> "shutdown"
        else -> "status $status"
    }

    /**
     * `wifi rssi -58 dBm, link 433 Mbps, 5180 MHz`.
     *
     * `getConnectionInfo()` is deprecated in favour of the network-callback APIs,
     * which need a `ConnectivityManager` request and a permission dance for one
     * number; the deprecated call is enough for a dev log.
     */
    @Suppress("DEPRECATION")
    fun wifi(context: Context): String = try {
        val manager = context.applicationContext
            .getSystemService(Context.WIFI_SERVICE) as WifiManager
        val info: WifiInfo? = manager.connectionInfo
        if (info == null) {
            "n/a"
        } else {
            "wifi rssi ${info.rssi} dBm, link ${info.linkSpeed} Mbps, ${info.frequency} MHz"
        }
    } catch (e: Exception) {
        "n/a"
    }
}
