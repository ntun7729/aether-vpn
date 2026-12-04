package com.aether.vpn

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Locale

data class AetherReleaseInfo(
    val tagName: String,
    val versionName: String,
    val title: String,
    val changelog: String,
    val apkUrl: String,
    val apkName: String,
    val apkSizeBytes: Long,
    val sha256Url: String,
    val htmlUrl: String
)

sealed class UpdateUiState {
    data object Idle : UpdateUiState()
    data object Checking : UpdateUiState()
    data class UpToDate(val currentVersion: String) : UpdateUiState()
    data class Available(val release: AetherReleaseInfo) : UpdateUiState()
    data class Downloading(
        val release: AetherReleaseInfo,
        val downloadedBytes: Long,
        val totalBytes: Long
    ) : UpdateUiState()
    data class Verifying(val release: AetherReleaseInfo) : UpdateUiState()
    data class ReadyToInstall(
        val release: AetherReleaseInfo,
        val apkFile: File,
        val verifiedSha256: String,
        val needsUnknownSourcesPerm: Boolean = false
    ) : UpdateUiState()
    data class Error(val message: String, val release: AetherReleaseInfo? = null) : UpdateUiState()
}

object AetherUpdateManager {
    private const val REPO_LATEST_API = "https://api.github.com/repos/ntun7729/aether-vpn/releases/latest"
    private const val PREFS_NAME = "aether_update_prefs"
    private const val KEY_LAST_CHECK_MS = "last_check_ms"
    private const val AUTO_CHECK_INTERVAL_MS = 6L * 60L * 60L * 1000L // 6 hours
    const val RELEASE_CERT_SHA256 = "20aa3222070c8349eca1882166d43d6cc838d9b1a701dd8605d2e18360b540d0"

    fun cleanupOldApks(context: Context) {
        runCatching {
            val dir = File(context.cacheDir, "updates")
            if (dir.exists()) {
                dir.listFiles()?.forEach { f ->
                    if (f.isFile && (f.name.endsWith(".apk") || f.name.endsWith(".tmp"))) {
                        if (System.currentTimeMillis() - f.lastModified() > 24L * 60L * 60L * 1000L) {
                            f.delete()
                        }
                    }
                }
            }
        }
    }

    fun shouldAutoCheck(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val last = prefs.getLong(KEY_LAST_CHECK_MS, 0L)
        return System.currentTimeMillis() - last >= AUTO_CHECK_INTERVAL_MS
    }

    private fun markChecked(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_LAST_CHECK_MS, System.currentTimeMillis())
            .apply()
    }

    fun parseSemver(raw: String): List<Int> {
        val cleaned = raw.trim().removePrefix("v").removePrefix("V").substringBefore("-").substringBefore("+")
        return cleaned.split(".").mapNotNull { it.toIntOrNull() }
    }

    fun isNewerVersion(remote: String, current: String): Boolean {
        val r = parseSemver(remote)
        val c = parseSemver(current)
        val len = maxOf(r.size, c.size)
        for (i in 0 until len) {
            val rv = r.getOrElse(i) { 0 }
            val cv = c.getOrElse(i) { 0 }
            if (rv != cv) return rv > cv
        }
        return false
    }

    fun readSigningCertSha256(context: Context): String {
        return try {
            val pm = context.packageManager
            val certBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val pi = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                val info = pi.signingInfo
                val sigs = if (info != null) {
                    if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
                } else null
                sigs?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                val pi = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                pi.signatures?.firstOrNull()?.toByteArray()
            }
            if (certBytes == null) return ""
            val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
            digest.joinToString("") { "%02x".format(it) }
        } catch (_: Throwable) {
            ""
        }
    }

    fun isReleaseSigned(context: Context): Boolean {
        return readSigningCertSha256(context).equals(RELEASE_CERT_SHA256, ignoreCase = true)
    }

    private fun openWithRedirects(
        rawUrl: String,
        accept: String,
        userAgent: String,
        connectTimeoutMs: Int = 10_000,
        readTimeoutMs: Int = 20_000
    ): HttpURLConnection {
        var currentUrl = rawUrl
        var redirects = 0
        while (redirects < 6) {
            val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                requestMethod = "GET"
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                setRequestProperty("Accept", accept)
                setRequestProperty("User-Agent", userAgent)
            }
            val code = conn.responseCode
            if (code in listOf(301, 302, 303, 307, 308)) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (loc.isNullOrBlank()) throw IllegalStateException("Redirect without Location header")
                currentUrl = if (loc.startsWith("http://") || loc.startsWith("https://")) {
                    loc
                } else {
                    URL(URL(currentUrl), loc).toString()
                }
                redirects++
                continue
            }
            return conn
        }
        throw IllegalStateException("Too many redirects")
    }

    suspend fun checkForUpdate(
        context: Context,
        currentVersion: String
    ): UpdateUiState = withContext(Dispatchers.IO) {
        try {
            val conn = openWithRedirects(
                rawUrl = REPO_LATEST_API,
                accept = "application/vnd.github+json",
                userAgent = "AetherVPN-Android/$currentVersion"
            )
            try {
                val code = conn.responseCode
                if (code != 200) {
                    return@withContext UpdateUiState.Error("GitHub API HTTP $code")
                }
                val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                val j = JSONObject(body)
                val tag = j.optString("tag_name", "").trim()
                val version = tag.removePrefix("v").removePrefix("V")
                if (version.isBlank()) {
                    return@withContext UpdateUiState.Error("Invalid release metadata")
                }
                markChecked(context)
                if (!isNewerVersion(version, currentVersion)) {
                    return@withContext UpdateUiState.UpToDate(currentVersion)
                }

                val assets = j.optJSONArray("assets")
                var apkUrl = ""
                var apkName = ""
                var apkSize = 0L
                var shaUrl = ""
                if (assets != null) {
                    for (i in 0 until assets.length()) {
                        val a = assets.optJSONObject(i) ?: continue
                        val name = a.optString("name", "")
                        val dl = a.optString("browser_download_url", "")
                        val sz = a.optLong("size", 0L)
                        if (name.endsWith(".apk", ignoreCase = true) && (apkUrl.isBlank() || name.contains("arm64", ignoreCase = true))) {
                            apkUrl = dl
                            apkName = name
                            apkSize = sz
                        }
                        if (name.equals("SHA256SUMS.txt", ignoreCase = true) || name.endsWith(".sha256", ignoreCase = true)) {
                            shaUrl = dl
                        }
                    }
                }
                if (apkUrl.isBlank()) {
                    return@withContext UpdateUiState.Error("Release $tag has no Android APK asset yet")
                }

                UpdateUiState.Available(
                    AetherReleaseInfo(
                        tagName = tag,
                        versionName = version,
                        title = j.optString("name", tag).ifBlank { tag },
                        changelog = j.optString("body", "").trim(),
                        apkUrl = apkUrl,
                        apkName = apkName,
                        apkSizeBytes = apkSize,
                        sha256Url = shaUrl,
                        htmlUrl = j.optString("html_url", "https://github.com/ntun7729/aether-vpn/releases")
                    )
                )
            } finally {
                conn.disconnect()
            }
        } catch (t: Throwable) {
            UpdateUiState.Error(t.message ?: "Update check failed")
        }
    }

    suspend fun downloadAndVerifyApk(
        context: Context,
        release: AetherReleaseInfo,
        currentVersion: String,
        onProgress: (downloaded: Long, total: Long) -> Unit
    ): UpdateUiState = withContext(Dispatchers.IO) {
        if (release.sha256Url.isBlank()) {
            return@withContext UpdateUiState.Error(
                "Release is missing SHA256SUMS.txt — refusing unverified install",
                release
            )
        }
        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        val safeName = release.apkName.replace(Regex("[^A-Za-z0-9._-]"), "_")
        val tmpFile = File(updatesDir, "$safeName.tmp")
        val finalFile = File(updatesDir, safeName)
        tmpFile.delete()

        try {
            // 1. Fetch expected SHA-256 checksum from GitHub Release SHA256SUMS.txt
            val expectedSha = run {
                val c = openWithRedirects(
                    rawUrl = release.sha256Url,
                    accept = "text/plain",
                    userAgent = "AetherVPN-Android/$currentVersion"
                )
                try {
                    if (c.responseCode != 200) {
                        throw IllegalStateException("Could not download SHA256SUMS.txt (HTTP ${c.responseCode})")
                    }
                    val lines = c.inputStream.bufferedReader(Charsets.UTF_8).use { it.readLines() }
                    var matched = ""
                    for (line in lines) {
                        val parts = line.trim().split(Regex("\\s+"))
                        if (parts.size >= 2 && parts[0].length == 64) {
                            val fname = parts.last().removePrefix("*")
                            if (fname.equals(release.apkName, ignoreCase = true) || fname.endsWith(".apk", ignoreCase = true)) {
                                matched = parts[0].lowercase(Locale.US)
                                break
                            }
                        }
                    }
                    matched
                } finally {
                    c.disconnect()
                }
            }
            if (expectedSha.length != 64) {
                return@withContext UpdateUiState.Error("No valid SHA-256 digest found in SHA256SUMS.txt", release)
            }

            // 2. Stream APK download and compute SHA-256 on the fly
            val conn = openWithRedirects(
                rawUrl = release.apkUrl,
                accept = "application/vnd.android.package-archive, application/octet-stream",
                userAgent = "AetherVPN-Android/$currentVersion",
                connectTimeoutMs = 15_000,
                readTimeoutMs = 60_000
            )
            val actualSha: String
            try {
                if (conn.responseCode != 200) {
                    return@withContext UpdateUiState.Error("APK download failed (HTTP ${conn.responseCode})", release)
                }
                val total = conn.contentLengthLong.takeIf { it > 0L } ?: release.apkSizeBytes
                val md = MessageDigest.getInstance("SHA-256")
                var downloaded = 0L
                var lastEmit = 0L
                BufferedInputStream(conn.inputStream, 32 * 1024).use { input ->
                    FileOutputStream(tmpFile).use { output ->
                        val buf = ByteArray(32 * 1024)
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            output.write(buf, 0, n)
                            md.update(buf, 0, n)
                            downloaded += n
                            val now = System.currentTimeMillis()
                            if (now - lastEmit >= 120L || downloaded == total) {
                                lastEmit = now
                                onProgress(downloaded, total)
                            }
                        }
                        output.flush()
                    }
                }
                actualSha = md.digest().joinToString("") { "%02x".format(it) }
            } finally {
                conn.disconnect()
            }

            // 3. Strict cryptographic SHA-256 verification before install
            if (!actualSha.equals(expectedSha, ignoreCase = true)) {
                tmpFile.delete()
                return@withContext UpdateUiState.Error(
                    "SHA-256 mismatch! Expected ${expectedSha.take(12)}…, got ${actualSha.take(12)}… — aborted.",
                    release
                )
            }

            finalFile.delete()
            if (!tmpFile.renameTo(finalFile)) {
                tmpFile.copyTo(finalFile, overwrite = true)
                tmpFile.delete()
            }
            val canInstall = context.packageManager.canRequestPackageInstalls()
            UpdateUiState.ReadyToInstall(
                release = release,
                apkFile = finalFile,
                verifiedSha256 = actualSha,
                needsUnknownSourcesPerm = !canInstall
            )
        } catch (t: Throwable) {
            tmpFile.delete()
            UpdateUiState.Error(t.message ?: "Download failed", release)
        }
    }

    fun launchApkInstaller(context: Context, apkFile: File): Boolean {
        if (!context.packageManager.canRequestPackageInstalls()) {
            val permIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(permIntent)
            return false
        }
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(installIntent)
        return true
    }
}

@Composable
fun AetherUpdateDialog(
    state: UpdateUiState,
    currentVersion: String,
    accent: Color,
    accentBright: Color,
    onAccent: Color,
    cardBg: Color,
    recessedBg: Color,
    borderColor: Color,
    onDismiss: () -> Unit,
    onStartDownload: (AetherReleaseInfo) -> Unit,
    onInstallNow: (File) -> Unit,
    onRetryCheck: () -> Unit
) {
    Dialog(
        onDismissRequest = {
            if (state !is UpdateUiState.Downloading && state !is UpdateUiState.Verifying) {
                onDismiss()
            }
        },
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        val release = when (state) {
            is UpdateUiState.Available -> state.release
            is UpdateUiState.Downloading -> state.release
            is UpdateUiState.Verifying -> state.release
            is UpdateUiState.ReadyToInstall -> state.release
            is UpdateUiState.Error -> state.release
            else -> null
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(
                    Brush.verticalGradient(
                        listOf(cardBg.copy(alpha = 0.98f), recessedBg.copy(alpha = 0.99f))
                    )
                )
                .border(
                    width = 1.dp,
                    brush = Brush.linearGradient(
                        listOf(accentBright.copy(alpha = 0.55f), borderColor, accent.copy(alpha = 0.25f))
                    ),
                    shape = RoundedCornerShape(24.dp)
                )
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(accentBright)
                        )
                        Text(
                            text = "VERIFIED SOFTWARE UPDATE",
                            fontSize = 9.5.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 1.sp,
                            color = accentBright
                        )
                    }
                    Text(
                        text = release?.let { "v$currentVersion  →  ${it.tagName}" } ?: "AetherVPN Updater",
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace,
                        color = Color(0xFFF4F4F5)
                    )
                }

                if (release != null && release.apkSizeBytes > 0L) {
                    Text(
                        text = String.format(Locale.US, "%.1f MB", release.apkSizeBytes / 1_048_576.0),
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = Color(0xFFA1A1AA),
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .background(recessedBg)
                            .border(1.dp, borderColor, RoundedCornerShape(999.dp))
                            .padding(horizontal = 9.dp, vertical = 4.dp)
                    )
                }
            }

            // Changelog preview
            if (release != null && release.changelog.isNotBlank()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 60.dp, max = 210.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(recessedBg.copy(alpha = 0.85f))
                        .border(1.dp, borderColor, RoundedCornerShape(14.dp))
                        .padding(12.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = release.changelog.replace("###", "").replace("##", "").replace("**", ""),
                        fontSize = 11.5.sp,
                        lineHeight = 16.sp,
                        color = Color(0xFFD4D4D8)
                    )
                }
            }

            // Status body
            when (state) {
                is UpdateUiState.Downloading -> {
                    val frac = if (state.totalBytes > 0L) {
                        (state.downloadedBytes.toFloat() / state.totalBytes.toFloat()).coerceIn(0f, 1f)
                    } else 0f
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "Downloading signed ARM64 APK…",
                                fontSize = 11.sp,
                                color = Color(0xFFE4E4E7)
                            )
                            Text(
                                text = "${(frac * 100).toInt()}%",
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = accentBright
                            )
                        }
                        LinearProgressIndicator(
                            progress = { frac },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(6.dp)
                                .clip(RoundedCornerShape(999.dp)),
                            color = accentBright,
                            trackColor = recessedBg
                        )
                    }
                }
                is UpdateUiState.Verifying -> {
                    Text(
                        text = "Verifying SHA-256 digest against SHA256SUMS.txt…",
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace,
                        color = accentBright
                    )
                }
                is UpdateUiState.ReadyToInstall -> {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(accent.copy(alpha = 0.12f))
                            .border(1.dp, accentBright.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
                            .padding(11.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "SHA-256 VERIFIED ✓",
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = accentBright
                        )
                        Text(
                            text = state.verifiedSha256,
                            fontSize = 9.sp,
                            fontFamily = FontFamily.Monospace,
                            color = Color(0xFFA1A1AA),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (state.needsUnknownSourcesPerm) {
                            Text(
                                text = "Grant 'Install unknown apps' for AetherVPN, then return and tap Install.",
                                fontSize = 10.5.sp,
                                color = Color(0xFFFBBF24)
                            )
                        }
                    }
                }
                is UpdateUiState.Error -> {
                    Text(
                        text = state.message,
                        fontSize = 11.5.sp,
                        color = Color(0xFFFB7185)
                    )
                }
                else -> {
                    Text(
                        text = "Verified against release SHA256SUMS.txt & signed with AetherVPN persistent key for seamless in-place upgrade.",
                        fontSize = 11.sp,
                        lineHeight = 15.sp,
                        color = Color(0xFFA1A1AA)
                    )
                }
            }

            // Action Buttons
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (state !is UpdateUiState.Downloading && state !is UpdateUiState.Verifying) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(14.dp))
                            .background(recessedBg)
                            .border(1.dp, borderColor, RoundedCornerShape(14.dp))
                            .clickable { onDismiss() }
                            .padding(vertical = 12.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = "Later",
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = Color(0xFFA1A1AA)
                        )
                    }
                }

                when (state) {
                    is UpdateUiState.Available -> {
                        Box(
                            modifier = Modifier
                                .weight(1.4f)
                                .clip(RoundedCornerShape(14.dp))
                                .background(Brush.horizontalGradient(listOf(accent, accentBright)))
                                .clickable { onStartDownload(state.release) }
                                .padding(vertical = 12.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Download & Verify",
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Bold,
                                color = onAccent
                            )
                        }
                    }
                    is UpdateUiState.ReadyToInstall -> {
                        Box(
                            modifier = Modifier
                                .weight(1.4f)
                                .clip(RoundedCornerShape(14.dp))
                                .background(Brush.horizontalGradient(listOf(accent, accentBright)))
                                .clickable { onInstallNow(state.apkFile) }
                                .padding(vertical = 12.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = if (state.needsUnknownSourcesPerm) "Allow & Install" else "Install Update",
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Bold,
                                color = onAccent
                            )
                        }
                    }
                    is UpdateUiState.Error -> {
                        Box(
                            modifier = Modifier
                                .weight(1.4f)
                                .clip(RoundedCornerShape(14.dp))
                                .background(accent.copy(alpha = 0.22f))
                                .border(1.dp, accentBright, RoundedCornerShape(14.dp))
                                .clickable {
                                    if (state.release != null) onStartDownload(state.release) else onRetryCheck()
                                }
                                .padding(vertical = 12.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = "Retry",
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Bold,
                                color = accentBright
                            )
                        }
                    }
                    else -> {
                        Spacer(Modifier.height(1.dp))
                    }
                }
            }
        }
    }
}
