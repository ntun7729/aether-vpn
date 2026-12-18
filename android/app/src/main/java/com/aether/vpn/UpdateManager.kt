package com.aether.vpn

import aethermobile.Aethermobile
import android.content.Context
import android.content.Intent
import android.net.Uri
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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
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
        // Final release (no pre-release suffix) is newer than same-version pre-release (e.g. 16.0.1 > 16.0.1-rc1)
        val remotePre = remote.trim().substringBefore("+").contains("-")
        val curPre = current.trim().substringBefore("+").contains("-")
        return curPre && !remotePre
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
            if (!currentUrl.startsWith("https://", ignoreCase = true)) {
                throw IllegalStateException("Refused non-HTTPS URL/redirect")
            }
            val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                requestMethod = "GET"
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                setRequestProperty("Accept", accept)
                setRequestProperty("Accept-Encoding", "identity")
                setRequestProperty("User-Agent", userAgent)
            }
            val code = try {
                conn.responseCode
            } catch (t: Throwable) {
                conn.disconnect()
                throw t
            }
            if (code in listOf(301, 302, 303, 307, 308)) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (loc.isNullOrBlank()) throw IllegalStateException("Redirect without Location header")
                val nextUrl = if (loc.startsWith("http://", ignoreCase = true) || loc.startsWith("https://", ignoreCase = true)) {
                    loc
                } else {
                    URL(URL(currentUrl), loc).toString()
                }
                if (!nextUrl.startsWith("https://", ignoreCase = true)) {
                    throw IllegalStateException("Refused HTTPS -> HTTP downgrade redirect")
                }
                currentUrl = nextUrl
                redirects++
                continue
            }
            return conn
        }
        throw IllegalStateException("Too many redirects")
    }

    private fun fetchTextTunnelAware(rawUrl: String, accept: String, currentVersion: String): String {
        val tunnelRunning = try { Aethermobile.isRunning() } catch (_: Throwable) { false }
        if (tunnelRunning) {
            val viaTunnel = try {
                Aethermobile.fetchURLViaTunnel(rawUrl, 15_000L)
            } catch (_: Throwable) {
                null
            }
            if (!viaTunnel.isNullOrBlank()) return viaTunnel
        }
        val conn = openWithRedirects(
            rawUrl = rawUrl,
            accept = accept,
            userAgent = "AetherVPN-Android/$currentVersion"
        )
        try {
            val code = conn.responseCode
            if (code != 200) {
                throw IllegalStateException("HTTP $code")
            }
            return conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    suspend fun checkForUpdate(
        context: Context,
        currentVersion: String
    ): UpdateUiState = withContext(Dispatchers.IO) {
        try {
            val body = fetchTextTunnelAware(
                rawUrl = REPO_LATEST_API,
                accept = "application/vnd.github+json",
                currentVersion = currentVersion
            )
            val j = JSONObject(body)
            val tag = j.optNonNullString("tag_name", "").trim()
            val version = tag.removePrefix("v").removePrefix("V")
            if (version.isBlank()) {
                return@withContext UpdateUiState.Error("Invalid release metadata")
            }
            if (!isNewerVersion(version, currentVersion)) {
                markChecked(context)
                return@withContext UpdateUiState.UpToDate(currentVersion)
            }

            val assets = j.optJSONArray("assets")
            var apkUrl = ""
            var apkName = ""
            var apkSize = 0L
            var exactSumsUrl = ""
            var apkShaUrl = ""
            var fallbackShaUrl = ""
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val a = assets.optJSONObject(i) ?: continue
                    val name = a.optNonNullString("name", "")
                    val dl = a.optNonNullString("browser_download_url", "")
                    val sz = a.optLong("size", 0L)
                    if (name.endsWith(".apk", ignoreCase = true) && (apkUrl.isBlank() || name.contains("arm64", ignoreCase = true))) {
                        apkUrl = dl
                        apkName = name
                        apkSize = sz
                    }
                    when {
                        name.equals("SHA256SUMS.txt", ignoreCase = true) -> exactSumsUrl = dl
                        name.endsWith(".apk.sha256", ignoreCase = true) -> apkShaUrl = dl
                        name.endsWith(".sha256", ignoreCase = true) && fallbackShaUrl.isBlank() -> fallbackShaUrl = dl
                    }
                }
            }
            val shaUrl = exactSumsUrl.ifBlank { apkShaUrl }.ifBlank { fallbackShaUrl }
            if (apkUrl.isBlank()) {
                return@withContext UpdateUiState.Error("Release $tag has no Android APK asset yet")
            }
            markChecked(context)

            UpdateUiState.Available(
                AetherReleaseInfo(
                    tagName = tag,
                    versionName = version,
                    title = j.optNonNullString("name", tag).ifBlank { tag },
                    changelog = j.optNonNullString("body", "").trim(),
                    apkUrl = apkUrl,
                    apkName = apkName,
                    apkSizeBytes = apkSize,
                    sha256Url = shaUrl,
                    htmlUrl = j.optNonNullString("html_url", "https://github.com/ntun7729/aether-vpn/releases")
                )
            )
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

        val hex64 = Regex("^[0-9a-fA-F]{64}$")

        try {
            // 1. Fetch expected SHA-256 checksum (tunnel-aware so updates work on censored ISPs!)
            val shaBody = fetchTextTunnelAware(release.sha256Url, "text/plain", currentVersion)
            val lines = shaBody.lineSequence().toList()
            var exactMatch = ""
            val apkMatches = mutableListOf<String>()
            for (line in lines) {
                val parts = line.trim().split(Regex("\\s+"))
                if (parts.size >= 2 && hex64.matches(parts[0])) {
                    val fname = parts.last().removePrefix("*").substringAfterLast('/')
                    val digest = parts[0].lowercase(Locale.US)
                    if (fname.equals(release.apkName, ignoreCase = true)) {
                        exactMatch = digest
                        break
                    } else if (fname.endsWith(".apk", ignoreCase = true)) {
                        apkMatches.add(digest)
                    }
                }
            }
            val expectedSha = exactMatch.ifBlank { if (apkMatches.size == 1) apkMatches[0] else "" }
            if (expectedSha.length != 64) {
                return@withContext UpdateUiState.Error("No valid SHA-256 digest matching ${release.apkName} in SHA256SUMS.txt", release)
            }

            // 2. Download APK (route through active VPN tunnel when connected, else direct HTTPS)
            val tunnelRunning = try { Aethermobile.isRunning() } catch (_: Throwable) { false }
            val actualSha: String = if (tunnelRunning) {
                val pollJob = launch(Dispatchers.IO) {
                    while (true) {
                        delay(150L)
                        try {
                            val pj = JSONObject(Aethermobile.getDownloadProgressJSON())
                            val d = pj.optLong("bytes", 0L)
                            val tot = pj.optLong("total", -1L).takeIf { it > 0L } ?: release.apkSizeBytes
                            withContext(Dispatchers.Main.immediate) { onProgress(d, tot) }
                        } catch (_: Throwable) {
                        }
                    }
                }
                try {
                    Aethermobile.downloadFileViaTunnel(release.apkUrl, tmpFile.absolutePath, 180_000L)
                } finally {
                    pollJob.cancel()
                }
            } else {
                val conn = openWithRedirects(
                    rawUrl = release.apkUrl,
                    accept = "application/vnd.android.package-archive, application/octet-stream",
                    userAgent = "AetherVPN-Android/$currentVersion",
                    connectTimeoutMs = 15_000,
                    readTimeoutMs = 60_000
                )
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
                                currentCoroutineContext().ensureActive()
                                val n = input.read(buf)
                                if (n <= 0) break
                                output.write(buf, 0, n)
                                md.update(buf, 0, n)
                                downloaded += n
                                val now = System.currentTimeMillis()
                                if (now - lastEmit >= 120L || downloaded == total) {
                                    lastEmit = now
                                    withContext(Dispatchers.Main.immediate) { onProgress(downloaded, total) }
                                }
                            }
                            output.flush()
                        }
                    }
                    md.digest().joinToString("") { String.format(Locale.US, "%02x", it) }
                } finally {
                    conn.disconnect()
                }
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
        if (!apkFile.exists() || apkFile.length() <= 0L) {
            return false
        }
        if (!context.packageManager.canRequestPackageInstalls()) {
            return runCatching {
                val permIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${context.packageName}")
                ).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(permIntent)
                false
            }.getOrDefault(false)
        }
        return runCatching {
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
            true
        }.getOrDefault(false)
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
    onRetryCheck: () -> Unit,
    textPrimary: Color = Color(0xFFF4F4F5),
    textSecondary: Color = Color(0xFFA1A1AA)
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
                        color = textPrimary
                    )
                }

                if (release != null && release.apkSizeBytes > 0L) {
                    Text(
                        text = String.format(Locale.US, "%.1f MB", release.apkSizeBytes / 1_048_576.0),
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = textSecondary,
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
                        color = textPrimary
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
                                color = textPrimary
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
                            color = textSecondary,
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
                        color = textSecondary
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
                            color = textSecondary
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
