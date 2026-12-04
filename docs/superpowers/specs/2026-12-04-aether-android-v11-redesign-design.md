# AetherVPN Android v11.0.0 "Obsidian Cockpit" Redesign, Signing & Auto-Update Spec

## 1. Goals
1. **Flagship "Obsidian Cockpit" UI Redesign:** Replace the flat 2-tab (`Tunnel` / `Menu` hub → 7 sub-screens) layout and 32 repetitive gray `SectionCard` rectangles with a spatial **4-Tab Floating Glass Dock** (`Cockpit` · `Nodes` · `Engine` · `System`), frosted obsidian glass surfaces with specular rims, a new **PHANTOM Swarm Radar** 3rd hero visualizer, `LIVE` vs `RECONNECT` change badges, instant settings search, and collapsible glass accordions that cut vertical scrolling by ~60% without removing a single setting.
2. **Eliminate Server Settings Duplication:** Replace the duplicated 1,300-line `RoutesSubScreen` (which repeated Primary URL, Fallback URL, and Cloudflare Clean IP across 3 separate cards) with a single unified **Node Fleet** (`NodesFleetScreen.kt`) + modal bottom-sheet node editor + integrated Cloudflare Clean IP Scanner sheet.
3. **Persistent Cryptographic Release Signing:** Replace the ephemeral CI `debug` keystore with a persistent 4096-bit RSA PKCS12 release keystore stored in GitHub Actions Secrets (`ANDROID_KEYSTORE_B64`, `ANDROID_KEY_ALIAS`, `ANDROID_STORE_PASSWORD`, `ANDROID_KEY_PASSWORD`), verified on every CI build via `apksigner verify --print-certs`.
4. **Verified In-App Auto-Updater (`UpdateManager.kt`):** Check GitHub Releases (`ntun7729/aether-vpn/releases/latest`), compare semantic versions, download APK with live progress, strictly verify SHA-256 against `SHA256SUMS.txt`, and install seamlessly in-place via `FileProvider` + `PackageInstaller`.

## 2. Architecture & File Layout
- `android/app/build.gradle.kts` & `.github/workflows/build-apk.yml`: v1/v2/v3 PKCS12 release signing + CI signature verification (`versionName = "11.0.0"`, `versionCode = 42`).
- `android/app/src/main/AndroidManifest.xml` & `res/xml/file_paths.xml`: `REQUEST_INSTALL_PACKAGES` + scoped `FileProvider` (`cacheDir/updates/`).
- `android/app/src/main/java/com/aether/vpn/UpdateManager.kt`: GitHub Releases checker, semver comparator, streaming downloader, strict SHA-256 verifier, `FileProvider` installer, and Obsidian Glass Update Sheet UI.
- `android/app/src/main/java/com/aether/vpn/AetherDesignSystem.kt`: Shared `AetherPalette`, `LocalAetherPalette`, frosted `ObsidianGlassCard`, `GlassAccordionCard`, `FloatingGlassDock`, `SegmentedGlassBar`, `SmartFloatingApplyBar`, `LiveStatusBadge`, and `ThemeOrbTile`.
- `android/app/src/main/java/com/aether/vpn/SwarmRadarCanvas.kt`: 3rd Hero Mode (`radar`) live PHANTOM v5 multi-carrier constellation + `LiveCarrierTelemetryBars`.
- `android/app/src/main/java/com/aether/vpn/NodesFleetScreen.kt`: Deduplicated Unified Node Fleet + Modal Node Editor Sheet + Integrated Cloudflare Clean IP Scanner Sheet + Compact Failover Policy Accordion.
- `android/app/src/main/java/com/aether/vpn/MainActivity.kt`: Streamlined 4-tab `AetherApp` shell (`Cockpit`, `Nodes`, `Engine` [Protocol/Stealth/DNS + Search], `System` [Diagnostics/Split Apps/Sync & Updates + Theme Studio]), preserving 100% compatibility with `ConfigStore.kt`, `AetherVpnService.kt`, `Aethermobile`, and Railway live sync.

## 3. Security & Non-Goals
- Keystore and passwords are NEVER committed to git (stored in GitHub Actions Secrets + local `~/.aether-signing/`).
- Auto-updater refuses installation if `SHA256SUMS.txt` is missing or digest mismatches.
- One-time uninstall/reinstall required when migrating from `v10.0.0` (ephemeral debug key) to `v11.0.0` (persistent release key); all subsequent updates install in-place.
