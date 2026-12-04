# AetherVPN v11.2.0 — Calm Proton-Inspired Whole-App Redesign

**Date:** 2026-12-04  
**Target:** Android app (`android/app/`, `v11.2.0` / `versionCode 44`)  
**Status:** Draft for approval

---

## 1. Intent & Why

Even after disabling gyroscope tilt and background shaders in `v11.1.0`, the Android app still feels visually heavy, noisy, and tiring to scan:
- **Home** opens with a `QUANTUM / GLOBE / RADAR / RACE` pill bar, a complex mechanical dial, and a live moving throughput graph.
- **Settings** exposes 40+ technical knobs across 3 sub-tabs, 16 transport bento tiles filled with ALL-CAPS monospace badges, and a search bar just to navigate them.
- **Duplicated actions** appear across tabs (`Pull`/`Push` in both Settings and System; `Import`/`Share` in both Servers and System; `Race` in both Home and Servers).
- **Harsh visual contrast** (`#09090B` near-black with bright neon emerald and shouting ALL-CAPS monospace text) creates eye fatigue.

This redesign replaces the entire Android visual and navigation experience with a **calm, Proton VPN-inspired 3-tab app** (`Home` · `Servers` · `Settings`) built on soft charcoal-slate surfaces, clean sans-serif typography, generous whitespace, and grouped settings lists — while keeping **100% of AetherVPN's underlying protocol, stealth, sync, diagnostics, and auto-update features** intact.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Calm at first glance:** Soft dark slate surfaces (`#16141C` / `#1F1D29`), gentle Proton-inspired violet default accent (`#6D4AFF`), calm sage-mint connected indicator (`#1EA885`), zero harsh glare.
- **Zero motion sickness:** Zero continuous/looping animations, zero gyroscope tilt, zero aurora shaders, zero spinning orbital rings, zero bouncing charts, zero rolling odometer digits. Only quiet 150–200ms fade/color state transitions on user interaction.
- **Effortless 3-tab structure:** `Home`, `Servers`, and `Settings` — no separate `System` tab and no duplicated buttons across tabs.
- **Clean grouped Settings:** Everyday controls right up front in familiar Android/Proton grouped rows; all power-user controls (16 transports, PHANTOM v5 tuning, Stealth/Anti-DPI, Diagnostics, Access Key) cleanly organized inside dedicated **Advanced** drill-down sub-pages with back navigation.
- **Bulletproof text layout:** Pure readable Sans-Serif in Title/Sentence Case everywhere (monospace reserved strictly for numeric telemetry values and masked keys), with `maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis` on trailing values/chips/tabs and `Modifier.weight(1f)` on titles so no word can ever wrap vertically.

### Non-Goals
- No changes to Go tunnel core (`core/`, `mobile/`), Railway server (`cmd/aether-server/`), or Cloudflare Worker (`cf-worker/`).
- No removal of any protocol, stealth option, DNS option, Split Apps, Diagnostics tool, Server ↔ Mobile sync behavior, `aether://` URI format, Quick Settings Tile, Home Widget, or SHA-256 auto-updater.

### Anti-Goals (Failure Conditions)
- Re-introducing `QUANTUM / GLOBE / RADAR` switchers, 3D globes, radar canvases, or live oscillating speed charts on Home.
- Stacking all 16 transport tiles or dozens of switches directly onto the top-level Settings screen.
- Using ALL-CAPS monospace badges (`FLAGSHIP`, `VIDEO-CDN`, `LIVE`, `RECONNECT`, etc.) anywhere in headers or list rows.
- Duplicating Sync or Import/Share controls across multiple tabs.

---

## 3. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **A. Proton-Style 3-Tab (`Home` · `Servers` · `Settings`)** | Calm 1-button Home, clean vertical Servers list, grouped Settings list with **Advanced** drill-down sub-pages (`Protocol`, `Stealth`, `Diagnostics`, `Access Key`). | Cleanest daily flow, zero tab confusion, zero duplicated buttons; power-user knobs take 1 extra tap (`Settings → Advanced`). | **Selected** |
| **B. Ultra-Minimal 2-Tab (`Home` · `Settings`)** | Moves Servers into a bottom sheet launched from Home. | Fewest tabs for single-server use, but cramped for managing/racing/editing multiple nodes and scanning Cloudflare IPs. | Rejected |
| **C. Restyled 4-Tab (`Home` · `Servers` · `Settings` · `Tools`)** | Keeps Diagnostics & Split Apps on a 4th bottom tab. | 1-tap Diagnostics access, but keeps extra bottom-bar surface that most daily sessions don't need. | Rejected |

---

## 4. Calm Design System (`AetherDesignSystem.kt`)

### Color Palette
- **Soft Slate (Default, `amoledBlack = false`):**
  - Background: `#16141C`
  - Card / Group Surface: `#1F1D29`
  - Elevated Surface: `#272434`
  - Recessed / Input Surface: `#131119`
  - Subtle Divider / Border: `#2E2B3D`
  - Text Primary: `#F2F1F6`
  - Text Secondary: `#A7A3B8`
  - Text Muted: `#77728A`
- **Pure Black (`amoledBlack = true`, optional in Appearance):** `#000000` bg, `#0D0D12` card, `#16161F` elevated, `#242430` border.
- **Accent Themes (Appearance):**
  - `proton` / `violet` **(Default)**: `#6D4AFF` primary, `#9D85FF` soft highlight, `#FFFFFF` on-accent.
  - `emerald` (Calm Sage): `#1EA885` primary, `#4CC9A8` soft highlight, `#041B15` on-accent.
  - `ocean` (Soft Blue): `#3B82F6` primary, `#7AB3FF` soft highlight, `#FFFFFF` on-accent.
  - `slate` (Mist Slate): `#8B95A8` primary, `#CBD5E1` soft highlight, `#0E1117` on-accent.
  - `dynamic` (Android 12+ Material You Wallpaper).
- **Semantic Status Colors (fixed & calm across themes):**
  - Connected / Protected: `#1EA885` (calm sage-mint)
  - Connecting: `#D99B38` (warm ochre)
  - Error / Warning: `#DC6B7B` (soft coral-rose)
- **Upgrade Theme Migration (Builder Call):** Add a one-time `ui_v112_calm_migrated` SharedPreferences boolean so existing `v11.0.0`/`v11.1.0` installs carrying the old default `"emerald"` migrate cleanly to `"violet"` (Proton Soft Slate) once on first launch, while still letting the user switch to Calm Sage / Ocean / Slate / Dynamic / AMOLED anytime.

### Typography & Motion Rules
- **Font:** System Sans-Serif (`FontFamily.Default`) across all titles, section headers, rows, buttons, and descriptions. `FontFamily.Monospace` is restricted strictly to live numeric stats (`14.5 Mbps`, `42 ms`), server host/IP hints where helpful, and masked PSK display.
- **Scale:** Page title `22sp` SemiBold · Section header `12sp` Medium (`TextSecondary`, Title Case, 16dp top margin) · Row title `15sp` Medium (`TextPrimary`) · Row subtitle & trailing value `13sp` Regular (`TextSecondary`).
- **Motion:** Zero infinite animations, zero `SensorManager` tilt, zero GPU shaders. State transitions use `tween(160..200)` fade/color only.

### Core Reusable Primitives
- `CalmTopBar(title, onBack?, trailing?)`: Clean 56dp header with optional back arrow (for Settings sub-pages) and single right action slot.
- `CalmSectionGroup(title?, content)`: Optional quiet section label followed by a single `RoundedCornerShape(18.dp)` matte card (`card` color + `1.dp` `border`). Rows inside are separated by `0.5.dp` inset hairlines (`16.dp` horizontal padding) — never cards nested inside cards.
- `CalmSettingRow(title, subtitle?, value?, badgeColor?, onClick)`: `56dp+` comfortable tap target; left column uses `Modifier.weight(1f)`; right side displays single-line `value` (`maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis`) + quiet chevron.
- `CalmToggleRow(title, subtitle?, checked, onCheckedChange)`: Clean title/subtitle on left (`weight(1f)`), Material3 `Switch` on right.
- `CalmRadioRow(title, subtitle?, selected, onClick)`: Clean radio dot + title/subtitle for preset/transport/cipher selection lists.
- `CalmBottomBar(selectedTab, onSelect, hasUpdateBadge)`: Flat docked 3-tab bar (`Home`, `Servers`, `Settings`) with subtle top border, crisp vector icons, single-line labels, and an update indicator dot on `Settings`.
- `CalmSaveBar(visible, label, isLiveOnly, onApply)`: Clean bottom pill shown only when a multi-field screen has unsaved edits.

---

## 5. Screen-by-Screen Architecture

To keep the codebase maintainable and avoid growing `MainActivity.kt`, new UI lives in clean focused files:

### 5.1 `CalmHomeScreen.kt` (Tab 1: Home)
- **Top bar:** `AetherVPN` on left; quiet `Update` pill on right *only* when `UpdateUiState.Available` or `ReadyToInstall`.
- **Status & Hero Block (centered, spacious, static):**
  - Clean 72dp soft circular shield badge (slate when idle, warm ochre when connecting, sage-mint when protected — completely still).
  - Status headline (`22sp` SemiBold): `Protected`, `Connecting…`, or `Unprotected`.
  - Quiet subtitle (`13.5sp` Regular): e.g., `Singapore · PHANTOM v5` (or `Tap Connect to secure your connection` when idle / `No server added` if unconfigured).
- **Primary Action Button:** Single full-width `54dp` rounded pill button (`RoundedCornerShape(16.dp)`):
  - Idle: solid Proton violet (`accent`) labeled `Connect`.
  - Connecting: tonal ochre/slate labeled `Cancel`.
  - Connected: calm outlined/tonal slate labeled `Disconnect`.
- **Quiet Connection Stats Strip (visible ONLY when `telemetry.running`):**
  - One clean `CalmSectionGroup` with a 3-column row: **Download** (`14.5 Mbps`), **Upload** (`3.8 Mbps`), **Latency** (`42 ms`), plus a quiet bottom caption showing `Session 00:12:45 · PHANTOM v5 · 4 carriers` (no oscillating graph, no carrier matrix, no scrolling text).
- **Active Server Card:**
  - Single `CalmSectionGroup`: row showing current server name + hostname on the left, `Change ›` on the right (switches to `Servers` tab).
  - If `savedNodes.size >= 2`, a second quiet row inside the same group: `Connect to fastest server` (runs `probeEndpoints` and switches to the lowest-latency server).
- **Error Banner:** Appears cleanly above the Connect button only if `errorText != null`, with a quiet `Dismiss` action.

### 5.2 `NodesFleetScreen.kt` (Tab 2: Servers)
- **Top bar:** `Servers` on left; `+ Add` pill button on right (opens the clean Add/Edit Node dialog, which also includes a 1-tap `Import from clipboard (aether://)` option so Import is never cluttering the top of the screen).
- **Quick Action Row:** Single quiet row inside a `CalmSectionGroup` (only when `nodes.size >= 1`): `Test latencies` and (when `nodes.size >= 2`) `Pick fastest`.
- **Saved Servers List:** Single `CalmSectionGroup` containing all saved nodes:
  - Each node row: soft status dot (sage-mint = Primary, ochre = Fallback, muted = standby), node name (`15sp` Medium), host + optional per-node transport override subtitle (`13sp`), single-line latency pill (`42 ms`) if probed, and a quiet `Edit` button.
  - Tapping a node makes it active Primary immediately (and reconnects cleanly if connected).
  - Edit dialog supports Name, URL, Clean IP, SNI, Host, Path, per-node Transport/Fingerprint, Set as Fallback, and Delete.
- **Collapsible "Failover & Clean IP" Section:** Collapsed by default (single clean expandable row at bottom) housing Auto-Fastest on connect, Auto-Return to primary, Dial Timeout, Session TTL, Decoy URL, and the Cloudflare Clean IP Scanner — keeping daily server selection calm and effortless.

### 5.3 `CalmSettingsScreen.kt` (Tab 3: Settings + Drill-Down Sub-Pages)
Uses a local sealed `SettingsRoute` state with Android `BackHandler(enabled = route != SettingsRoute.Root)` so the hardware/gesture Back button naturally navigates back to Settings Root before exiting the app.

#### Root Settings Screen (3 calm grouped sections, zero clutter):
1. **Connection**
   - `Connection Preset` → value: `PHANTOM v5` / `Balanced` / `Fast` / `Ghost` / `Custom` → opens `PresetScreen`
   - `DNS & Ad Blocking` → value: `AdGuard · Fake-IP` → opens `DnsScreen`
   - `Split Tunneling` → value: `All apps` or `N bypassed` → opens `SplitAppsScreen`
   - `Kill Switch` → `CalmSettingRow` displaying live Android System Lockdown status (`Active` / `Off`) and opening Android's native VPN Settings (`Settings.ACTION_VPN_SETTINGS`, matching how Proton VPN handles Android Always-on + Block connections without VPN — zero placebo switch)
   - `Connect on Boot` → inline `CalmToggleRow`
2. **Account & App**
   - `Sync & Backup` → value: `Auto-Sync On` / `Off` → opens `SyncBackupScreen` (**the single home** for Auto-Sync toggle, Pull from Railway, Push to Railway, Import `aether://`, and Share `aether://`)
   - `Appearance` → value: `Soft Slate · Violet` → opens `AppearanceScreen` (Accent picker + Pure Black AMOLED toggle)
   - `App Updates` → value: `v11.2.0` (or amber `Update available` badge) → triggers update check / opens update sheet
3. **Advanced**
   - `Protocol & Multi-Path` → value: `PHANTOM v5 · 4×` → opens `AdvProtocolScreen`
   - `Stealth & Encryption` → value: `XChaCha20 · PQ-1024` → opens `AdvStealthScreen`
   - `Diagnostics` → value: `Speed & probes` → opens `AdvDiagnosticsScreen`
   - `Access Key` → value: `Configured` / `Not set` → opens `AdvAccessKeyScreen`

#### Key Sub-Page Designs
- **`PresetScreen`:** 4 spacious `CalmRadioRow` items in one group (**PHANTOM v5 (Recommended)**, **Balanced (Aether-Mux)**, **Maximum Speed (Aether-Fast)**, **Heavy Stealth (Aether-Ghost)**) with plain-English 1-line descriptions. Selecting a preset applies immediately and syncs to Railway cleanly.
- **`DnsScreen`:** Clean grouped list: Fake-IP toggle, Block DoT toggle, Filter IPv6 AAAA toggle, SNI Ad-Block toggle, DNS Provider radio list (`AdGuard`, `Cloudflare`, `Google`, `AdGuard DoH`, `Cloudflare DoH`, `Quad9 DoH`, `Custom`), plus a collapsible Custom Block/Allow Domains group.
- **`SplitAppsScreen`:** Reuses the high-FPS `LazyColumn` app list from `BypassAppsSubScreen` restyled with `CalmTopBar`, clean search field, and `CalmToggleRow` / clean app rows + `Bypass LAN` toggle.
- **`SyncBackupScreen`:** Clean single screen for: Auto-Sync live toggle, `Pull from Server`, `Push to Server`, `Import aether:// from Clipboard`, `Copy aether:// Share Link`.
- **`AppearanceScreen`:** Clean `CalmRadioRow` accent selector (`Proton Violet`, `Calm Sage`, `Ocean Blue`, `Mist Slate`, `Dynamic Wallpaper`) + `Pure Black (AMOLED)` toggle.
- **`AdvProtocolScreen`:** Replaces the 16 noisy bento cards with clean categorized `CalmRadioRow` transport groups (*Recommended*: PHANTOM v5, Auto, WebSocket; *CDN & Media*: Aether-Media, Aether-Range, Aether-Asset, Aether-Pulse; *QUIC & Direct*: H3/QUIC, QUIC-Multi, Aether-Hybrid; *HTTP & Stealth*: XHTTP, gRPC, HTTP/2, Aether-RPC, Aether-WS-H2, Aether-DoH) + clean grouped rows for Media Persona (only shown when Media selected), Carriers (1–8 segmented/chip row), Window Profile, Single-Stream Striping, PHANTOM v5 switches (Adaptive XOR-FEC, 0-RTT Tickets, TOTP Paths, Asymmetric Swarm, Redundant Control), Connection Rotation, Keepalive Ping, and Idle Power Saver.
- **`AdvStealthScreen`:** Clean grouped lists for Cipher, Post-Quantum ML-KEM (`768` / `1024` / `Off`), ECH + Public ECH Domain, uTLS Fingerprint, TLS Fragmentation & Delay, Record Split, Wire Mask, Padding, Traffic Morphing, Chaff, QUIC Policy, ALPN, User-Agent, Rekey Interval, and a clean collapsible Custom Host/SNI/Path/Referer group.
- **`AdvDiagnosticsScreen`:** Wraps existing `DiagnosticsSubScreen` with `CalmTopBar` and passes the new calm `DiagPalette` colors (removing harsh neon emerald hardcoding).
- **`AdvAccessKeyScreen`:** Clean masked `AETHER_PSK` field with Show/Hide, Copy, and Save.

---

## 6. Wiring, Sync & Safety Guarantees

- **Zero Sync Regressions:** Keeps all `v11.1.0` sync fixes intact (`dnsPullGen++` + clearing `floatingSave` on background sync, authoritative `serverUpdatedAt` HTTPS confirmation, immediate live `auto_sync` push to Go core, normalized `customPath`).
- **Back Navigation:** Pressing system Back while inside any Settings sub-page returns to `SettingsRoute.Root`; pressing Back on `Servers` or `Settings` root switches to `Home`; pressing Back on `Home` exits cleanly.
- **No Dead Code Traps:** Unused old hero files (`AetherHero3D.kt`, `SwarmRadarCanvas.kt`, `AetherMotionEngine.kt`) can either be kept unreferenced or pruned cleanly — **Builder Call:** leave unused helper files untouched only if anything references them, or cleanly remove dead composables from `MainActivity.kt` while keeping `AetherVpnService.kt`, `AetherTileService.kt`, `AetherWidgetProvider.kt`, `BootReceiver.kt`, `ConfigStore.kt`, and `UpdateManager.kt` 100% intact.
- **Verification Gates:**
  1. `go vet ./...` & `go test -race -count=1 ./...` (ensure zero Go regressions).
  2. GitHub Actions `Build Android APK` compiles release APK cleanly and passes `apksigner verify` with the persistent release keystore.
  3. Release signed `v11.2.0` (`versionCode 44`) on GitHub Releases so `v11.1.0` upgrades in-place via `Settings → App Updates`.

---

## 7. Builder Decisions Made (Please Correct Any You Prefer Differently)

1. **Default Theme Migration:** Existing installs upgrading from `v11.1.0` will automatically transition once to the calm **Soft Slate + Proton Violet** palette (with Calm Sage / Ocean Blue / Mist Slate / Dynamic / Pure Black available in `Settings → Appearance`).
2. **Home Stats Visibility:** The 3-column speed/latency strip appears only when connected so the disconnected Home screen stays ultra-clean and quiet.
3. **Sync & Import Consolidation:** `Pull`, `Push`, `Import aether://`, and `Share aether://` live in one canonical place (`Settings → Sync & Backup`), plus `Import aether://` is conveniently reachable inside `Servers → + Add`.
