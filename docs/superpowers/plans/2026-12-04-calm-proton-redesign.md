# AetherVPN v11.2.0 — Calm Proton-Inspired Whole-App Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rebuild the entire AetherVPN Android UI (`v11.2.0`, `versionCode 44`) into a serene, Proton VPN-inspired 3-tab app (`Home` · `Servers` · `Settings`) with soft dark-slate surfaces, clean sans-serif grouped lists, drill-down Advanced settings, zero continuous motion, and zero duplicated actions — while preserving 100% of underlying VPN, sync, diagnostics, and auto-update capabilities.

**Architecture:** Replace the monolithic 6,538-line cockpit UI with four focused Kotlin modules in `com.aether.vpn`: (1) `AetherDesignSystem.kt` providing the Proton Soft Slate palette, semantic colors, and flat grouped-list primitives, (2) `CalmHomeScreen.kt` for the uncluttered 1-button Home tab, (3) `NodesFleetScreen.kt` refactored into the calm vertical Servers tab, and (4) `CalmSettingsScreen.kt` housing the grouped Settings root + all 10 drill-down sub-pages with system Back navigation. `MainActivity.kt` shrinks to the activity lifecycle, VPN service bridge, telemetry polling, sync engine, and 3-tab shell; unused 3D/radar/motion files (`AetherHero3D.kt`, `SwarmRadarCanvas.kt`, `AetherMotionEngine.kt`) are deleted cleanly.

**Tech Stack:** Kotlin, Jetpack Compose (`compose-bom:2025.05.01`, Material 3), `androidx.activity:activity-compose:1.10.1` (`BackHandler`), `gomobile` (`Aethermobile`), Gradle 8+, GitHub Actions CI (`apksigner verify`).

**Spec:** [docs/superpowers/specs/2026-12-04-calm-proton-redesign-design.md](../specs/2026-12-04-calm-proton-redesign-design.md)

## Global Constraints

- Android `versionName = "11.2.0"`, `versionCode = 44` (`android/app/build.gradle.kts`).
- Default palette: Soft Slate (`bg = #16141C`, `card = #1F1D29`, `elevated = #272434`, `recessed = #131119`, `border = #2E2B3D`, `textPrimary = #F2F1F6`, `textSecondary = #A7A3B8`, `textMuted = #77728A`), default accent Proton Violet (`#6D4AFF` / `#9D85FF` / `#FFFFFF`), fixed calm semantic colors (`connected = #1EA885`, `connecting = #D99B38`, `danger = #DC6B7B`).
- Zero infinite/looping animations, zero gyroscope tilt, zero aurora/shader backdrops, zero 3D globes, zero radar canvases, zero live bouncing charts. Transitions limited to `tween(150..200)` fade/color on interaction.
- Typography: System Sans-Serif (`FontFamily.Default`) everywhere in Title/Sentence Case; `FontFamily.Monospace` restricted strictly to live numeric stats and masked PSK display. Minimum readable font size `12.sp`.
- Strict anti-wrap rule: every trailing value, pill, badge, chip, tab, and button uses `maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis` and every left label column uses `Modifier.weight(1f)` inside `Row`.
- Zero changes to Go core (`core/`, `mobile/`), server (`cmd/aether-server/`), CF Worker (`cf-worker/`), or `AetherVpnService.kt` / `AetherTileService.kt` / `AetherWidgetProvider.kt` / `BootReceiver.kt`.
- Preserve all `v11.1.0` sync guarantees: `dnsPullGen++` + clear `floatingSave` on background sync, authoritative `serverUpdatedAt` HTTPS confirmation, immediate live `auto_sync` push to Go core, normalized `customPath`.

## Review Focus

1. **Upgrade theme migration from `v11.1.0`:** Existing installs have `accent_theme = "emerald"` persisted in `SharedPreferences`. One-time migration (`ui_v112_calm_migrated`) must transition legacy `"emerald"` to `"violet"` once so users immediately experience Soft Slate + Proton Violet, while respecting any subsequent manual choice (including switching back to `"emerald"`).
2. **Android System Kill Switch truthfulness:** `Settings → Connection → Kill Switch` must read `AetherVpnService.systemLockdownEnabled` and open `Settings.ACTION_VPN_SETTINGS` (no placebo switch bound to unused `cfg.killSwitch`).
3. **Hardware Back button stack order:** Pressing Back inside a Settings sub-page (`settingsRoute != SettingsRoute.Root`) must return to `SettingsRoute.Root` (NOT jump straight to Home or exit). Pressing Back on `Servers` or `Settings` root switches to `Home`; pressing Back on `Home` exits. Switching bottom tabs resets `settingsRoute = SettingsRoute.Root` and clears `floatingSave`.
4. **Live background sync while editing a Settings sub-page:** When Railway pushes a new config while the user has `DNS`, `Protocol`, or `Stealth` open, incrementing `pullGen` must reset local draft `remember(..., pullGen)` states and clear `floatingSave = null` so stale drafts cannot overwrite Railway.
5. **16-transport & stealth parity + narrow-screen wrapping:** Every single one of the 16 transports, 5 ciphers, PQ levels, ECH domains, TLS frag modes, PHANTOM v5 toggles, DNS presets, Split Apps, Diagnostics, and `aether://` Import/Share must remain reachable and never wrap vertically on 360dp-wide screens.

---

### Task 1: Calm Palette, Upgrade Migration & Proton Design Primitives

**Files:**
- Modify: `android/app/src/main/java/com/aether/vpn/ConfigStore.kt` (lines 166, 967–971: default `accentTheme = "violet"`, one-time `ui_v112_calm_migrated` migration in `ConfigStore.load`)
- Modify: `android/app/src/main/java/com/aether/vpn/AetherDesignSystem.kt` (rewrite cleanly with Soft Slate palette, `AppTab` 3-tab enum, `CalmPalette`, `LocalCalmPalette`, `triggerCalmHaptic`, and all flat Proton-style primitives)

**Interfaces:**
- Produces:
  - `enum class AppTab(val label: String) { HOME("Home"), SERVERS("Servers"), SETTINGS("Settings") }`
  - `data class CalmPalette(val bg: Color, val card: Color, val elevated: Color, val recessed: Color, val border: Color, val textPrimary: Color, val textSecondary: Color, val textMuted: Color, val accent: Color, val accentSoft: Color, val accentBright: Color, val onAccent: Color, val connected: Color, val connecting: Color, val danger: Color)`
  - `fun buildCalmPalette(accentKey: String, amoledBlack: Boolean, dynamicPrimary: Color? = null, dynamicSecondary: Color? = null): CalmPalette`
  - `val LocalCalmPalette: ProvidableCompositionLocal<CalmPalette>`
  - `fun triggerCalmHaptic(context: Context, connected: Boolean)`
  - `CalmTopBar(title: String, onBack: (() -> Unit)? = null, trailing: (@Composable () -> Unit)? = null)`
  - `CalmSectionGroup(title: String? = null, footer: String? = null, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit)`
  - `CalmRowDivider()`
  - `CalmSettingRow(title: String, subtitle: String? = null, value: String? = null, valueColor: Color? = null, statusDot: Color? = null, showChevron: Boolean = true, onClick: () -> Unit)`
  - `CalmToggleRow(title: String, subtitle: String? = null, checked: Boolean, onCheckedChange: (Boolean) -> Unit)`
  - `CalmRadioRow(title: String, subtitle: String? = null, selected: Boolean, onClick: () -> Unit)`
  - `CalmCollapsibleSection(title: String, summary: String, initiallyExpanded: Boolean = false, content: @Composable ColumnScope.() -> Unit)`
  - `CalmTextField(value: String, onValueChange: (String) -> Unit, label: String, placeholder: String = "", singleLine: Boolean = true, isPassword: Boolean = false, trailing: (@Composable () -> Unit)? = null)`
  - `CalmChipRow(options: List<Pair<String, String>>, selectedKey: String, onSelect: (String) -> Unit)`
  - `CalmBottomBar(selectedTab: AppTab, onSelect: (AppTab) -> Unit, hasUpdateBadge: Boolean)`
  - `CalmSaveBar(visible: Boolean, label: String, isLiveOnly: Boolean, onApply: () -> Unit)`
  - Minimalist static Canvas vector icons (`CalmShieldIcon`, `CalmBackIcon`, `CalmChevronIcon`, `CalmCheckIcon`).

- [ ] **Step 1:** Update `ConfigStore.kt` default `accentTheme = "violet"` and add one-time `ui_v112_calm_migrated` migration in `ConfigStore.load` (migrates legacy `"emerald"` to `"violet"` once and sets the flag; preserves any user choice thereafter).
- [ ] **Step 2:** Rewrite `AetherDesignSystem.kt` implementing all `CalmPalette` tokens, `AppTab`, `triggerCalmHaptic`, and calm Proton primitives with strict single-line guards and zero infinite animations.
- [ ] **Step 3:** Run Python lexical brace/paren/bracket validator on `ConfigStore.kt` and `AetherDesignSystem.kt`.

---

### Task 2: Calm Home Screen (`CalmHomeScreen.kt`)

**Files:**
- Create: `android/app/src/main/java/com/aether/vpn/CalmHomeScreen.kt`

**Interfaces:**
- Consumes: `CalmPalette`, `LocalCalmPalette`, `CalmSectionGroup`, `CalmRowDivider`, `CalmSettingRow`, `CalmShieldIcon`, `AetherConfig`, `LiveTelemetry`, `UpdateUiState`, `extractHost`, `fmtDuration`, `protocolProfileLabel`, `transportLabel`.
- Produces:
  - `@Composable fun CalmHomeScreen(cfg: AetherConfig, telemetry: LiveTelemetry, updateState: UpdateUiState, errorText: String?, onDismissError: () -> Unit, onOpenUpdateDialog: () -> Unit, onToggleConnect: () -> Unit, onOpenServers: () -> Unit, onQuickFastest: (onDone: () -> Unit) -> Unit)`

- [ ] **Step 1:** Implement `CalmHomeScreen.kt` with:
  - Quiet top bar (`AetherVPN` + static shield emblem on left; soft `Update` pill on right only when `Available`/`ReadyToInstall`).
  - Centered static 80dp circular shield badge (slate idle, ochre connecting, sage-mint protected), `24.sp` status title (`Protected` / `Connecting…` / `Unprotected`), and 1-line server+preset subtitle.
  - Inline dismissible error banner when `errorText != null`.
  - Full-width `54.dp` primary action pill (`Connect` / `Cancel` / `Disconnect`).
  - Quiet 3-column stats group (`Download` · `Upload` · `Ping` + subtle `Session · carriers · security` footer) shown ONLY when `telemetry.running`.
  - Active Server quick group (`Server` → `Change ›`, plus `Fastest server` row when `savedNodes.size >= 2`).
- [ ] **Step 2:** Verify lexical balance and zero infinite animations (`rememberInfiniteTransition` must not appear).

---

### Task 3: Calm Servers Screen (`NodesFleetScreen.kt`)

**Files:**
- Modify: `android/app/src/main/java/com/aether/vpn/NodesFleetScreen.kt`

**Interfaces:**
- Consumes: `CalmPalette`, `LocalCalmPalette`, `CalmTopBar`, `CalmSectionGroup`, `CalmRowDivider`, `CalmToggleRow`, `CalmCollapsibleSection`, `CalmTextField`, `CalmChipRow`, `AetherConfig`, `ServerNode`, `Aethermobile.pingEndpointWithIP`, `Aethermobile.probeEndpoints`, `Aethermobile.scanCloudflareIPs`.
- Produces:
  - `@Composable fun NodesFleetScreen(cfg: AetherConfig, pullGen: Int, onSaveAndSync: (AetherConfig) -> Unit, onImportUri: () -> Unit, onFloatingChange: (label: String?, isLiveOnly: Boolean, onApply: (() -> Unit)?) -> Unit)`

- [ ] **Step 1:** Refactor `NodesFleetScreen.kt` into the serene Proton Servers layout:
  - `CalmTopBar(title = "Servers", trailing = "+ Add" pill)`.
  - Quick latency action strip (`Test latencies` + `Pick fastest` when 2+ nodes) inside one clean horizontal row.
  - Single `CalmSectionGroup` listing every saved server with status dot (sage-mint Primary, amber Fallback, muted standby), name, host subtitle, clean latency label, tap-to-select Primary, and quiet `Edit` button.
  - Collapsed-by-default `CalmCollapsibleSection("Failover & Cloudflare Edge", ...)` holding Auto-Fastest on connect, Auto-Return, Dial Timeout, Session TTL, Decoy URL, and Cloudflare Clean IP Scanner.
  - Clean Add/Edit Node modal dialog with 1-tap `Import from clipboard (aether://)` when adding, Name/URL fields, collapsible Advanced Overrides (Clean IP, SNI, Host, Path, Transport, Fingerprint), Set as Fallback, and Delete.
- [ ] **Step 2:** Verify zero ALL-CAPS monospace pills (`PRIMARY`, `FALLBACK`, `NODES`, `+ ADD NODE`) remain and lexical checks pass.

---

### Task 4: Calm Grouped Settings Hub & All Sub-Pages (`CalmSettingsScreen.kt`)

**Files:**
- Create: `android/app/src/main/java/com/aether/vpn/CalmSettingsScreen.kt`

**Interfaces:**
- Consumes: `CalmPalette`, `LocalCalmPalette`, `CalmTopBar`, `CalmSectionGroup`, `CalmRowDivider`, `CalmSettingRow`, `CalmToggleRow`, `CalmRadioRow`, `CalmCollapsibleSection`, `CalmTextField`, `CalmChipRow`, `AetherConfig`, `UpdateUiState`, `FloatingSaveState`, `DiagnosticsSubScreen`, `DiagPalette`, `AetherVpnService.systemLockdownEnabled`, `Aethermobile.probeECH`.
- Produces:
  - `sealed class SettingsRoute { object Root; object Preset; object Dns; object SplitApps; object SyncBackup; object Appearance; object AdvProtocol; object AdvStealth; object AdvDiagnostics; object AdvAccessKey }`
  - `@Composable fun CalmSettingsScreen(route: SettingsRoute, onNavigate: (SettingsRoute) -> Unit, cfg: AetherConfig, pullGen: Int, running: Boolean, currentVersion: String, updateState: UpdateUiState, pulling: Boolean, onSyncConfig: (AetherConfig, reconnectIfNeeded: Boolean) -> Unit, onSaveLocalConfig: (AetherConfig, reconnectIfNeeded: Boolean) -> Unit, onToggleAutoSync: (Boolean) -> Unit, onToggleFakeIp: (Boolean) -> Unit, onPullSync: () -> Unit, onPushSync: () -> Unit, onImportUri: () -> Unit, onCopyUri: () -> Unit, onCheckUpdates: () -> Unit, onOpenUpdateDialog: () -> Unit, onFloatingSave: (FloatingSaveState?) -> Unit)`

- [ ] **Step 1:** Implement Settings Root with 3 clean grouped sections (`Connection`, `Sync & Appearance`, `Advanced`):
  - `Connection`: Preset, DNS & Ad Blocking, Split Tunneling, Kill Switch (live `systemLockdownEnabled` → `Settings.ACTION_VPN_SETTINGS`), Connect on Boot (inline toggle).
  - `Sync & Appearance`: Sync & Backup, Appearance, App Updates.
  - `Advanced`: Protocol & Multi-Path, Stealth & Encryption, Diagnostics, Access Key.
- [ ] **Step 2:** Implement every drill-down sub-page cleanly:
  - `Preset`: 4 `CalmRadioRow` items (PHANTOM v5, Balanced, Fast, Ghost) applying immediately.
  - `Dns`: Fake-IP, Block DoT, Filter IPv6 AAAA, SNI AdBlock + custom block/allow domains, QUIC/UDP policy, DNS Provider radio list (`AdGuard`, `AdGuard DoH`, `Cloudflare DoH`, `Quad9 DoH`, `Cloudflare`, `Google`, `Custom`). Zero duplicate sync buttons!
  - `SplitApps`: Clean calm restyled `LazyColumn` installed app filter + Bypass LAN toggle + live apply/reconnect.
  - `SyncBackup`: Single canonical home for Auto-Sync toggle, Pull from Server, Push to Server, Import `aether://`, Copy `aether://`.
  - `Appearance`: Clean radio list for Accent (`Proton Violet`, `Calm Sage`, `Ocean Blue`, `Mist Slate`, `Dynamic Wallpaper`) + `Pure Black (AMOLED)` toggle.
  - `AdvProtocol`: Clean grouped radio list for all 16 transports (*Recommended*, *CDN & Media*, *QUIC & Direct*, *HTTP & Stealth*) + conditional Media Persona + Carriers (1–8), Window, Striping, PHANTOM v5 toggles (XOR-FEC, 0-RTT, TOTP Paths, Asymmetric Swarm, Redundant Control), Rotation, Keepalive, Idle Power.
  - `AdvStealth`: Clean grouped controls for Cipher, Post-Quantum (`768` / `1024` / `Off`), ECH + Public ECH Domain + Probe ECH, uTLS Fingerprint, TLS Fragmentation & Delay, Record Split, Wire Mask, Padding, Morphing, Chaff, ALPN, User-Agent, Rekey Interval, and collapsible Custom Host/SNI/Path/Referer/Rotate Paths.
  - `AdvDiagnostics`: Wraps `DiagnosticsSubScreen` with calm `DiagPalette`.
  - `AdvAccessKey`: Masked `AETHER_PSK` editor with Show/Hide, Copy, and Save.
- [ ] **Step 3:** Verify `DisposableEffect` clears `floatingSave` on route exit and `pullGen` resets all draft states cleanly.

---

### Task 5: Wire Slim `MainActivity.kt`, Prune Legacy Motion Files, Bump to `v11.2.0` & Verify CI + Release

**Files:**
- Modify: `android/app/src/main/java/com/aether/vpn/MainActivity.kt` (replace legacy cockpit composables with `CalmHomeScreen`, `NodesFleetScreen`, `CalmSettingsScreen`, `CalmBottomBar`, `CalmSaveBar`, and stacked `BackHandler`; keep all VPN lifecycle, telemetry polling, HTTPS/tunnel sync, `aether://` helpers, and update dialog intact)
- Modify: `android/app/src/main/java/com/aether/vpn/DiagnosticsScreen.kt` (ensure calm sans-serif readability and zero hardcoded neon colors if any)
- Modify: `android/app/build.gradle.kts` (`versionCode = 44`, `versionName = "11.2.0"`)
- Delete: `android/app/src/main/java/com/aether/vpn/AetherHero3D.kt`, `android/app/src/main/java/com/aether/vpn/SwarmRadarCanvas.kt`, `android/app/src/main/java/com/aether/vpn/AetherMotionEngine.kt`

- [ ] **Step 1:** Update `MainActivity.kt` cleanly:
  - Keep `internal` helper functions (`LiveTelemetry`, `FloatingSaveState`, label formatters, `inferProtocolProfile`, `normalizedPath`, `extractHost`, `fmtDuration`, `fmtBytes`, sync & `aether://` functions) accessible to the new screen files.
  - Wire 3-tab `AppTab` navigation (`HOME`, `SERVERS`, `SETTINGS`) + `settingsRoute: SettingsRoute` + layered `BackHandler` (sub-page → Settings Root → Home → exit).
  - Reset `settingsRoute = SettingsRoute.Root` and `floatingSave = null` on tab switch.
  - Wire `LocalCalmPalette` + `MaterialTheme` using `buildCalmPalette`.
- [ ] **Step 2:** Delete `AetherHero3D.kt`, `SwarmRadarCanvas.kt`, `AetherMotionEngine.kt` and bump `build.gradle.kts` to `versionCode = 44`, `versionName = "11.2.0"`.
- [ ] **Step 3:** Run full local verification:
  - Lexical Kotlin syntax/delimiter audit across all `.kt` files + grep verify zero `rememberInfiniteTransition`, zero `SensorManager`, zero unresolved deleted references.
  - `go vet ./...` and `go test -race -count=1 ./...` in repo root and `desktop/`.
- [ ] **Step 4:** Commit & push to `main`, watch GitHub Actions `Build Android APK` pass compilation + `apksigner verify`.
- [ ] **Step 5:** Download signed `app-release.apk`, generate `SHA256SUMS.txt`, publish GitHub Release `v11.2.0`, and verify `releases/latest` API returns both assets cleanly.
