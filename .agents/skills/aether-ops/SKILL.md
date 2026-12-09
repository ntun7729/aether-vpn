---
name: aether-ops
description: >-
  Operational runbook for AetherVPN: live E2E and 1-by-1 speedtesting bypassing a
  host VPN TUN on WSL2, Railway + Cloudflare Tunnel deployment verification, and
  publishing signed Android GitHub Releases for the in-app updater. Use when
  testing against the live server, deploying to Railway, or cutting an Android
  release.
---

# AetherVPN Operational Runbook

## 1. Live Testing & Speedtests (Bypassing Host VPN TUN in WSL2)

1. **Discover interfaces:** Run `wsl ip -4 route` to identify the host VPN TUN (lower metric, e.g. `eth1`) vs. the physical LAN/Wi-Fi interface (e.g. `eth0`).
2. **Build as normal user, run as root:** Compile Go probe/benchmark binaries as the regular WSL user (`/home/nyan/.local/go/bin/go build -o /tmp/<bin> ...`) so `/home/nyan/go` module cache is reused, then run with `wsl -u root /tmp/<bin>` so `Endpoint.BindInterface = "eth0"` (`SO_BINDTODEVICE`) succeeds for TCP, UDP/QUIC, and DNS.
3. **Never print secrets:** Read PSK/endpoints in-process from gitignored `aether.local.json`; never echo PSK, tokens, or admin keys to stdout or logs.
4. **Fair 1-by-1 speedtest hygiene:**
   - Call `carrier.EvictSharedH3All()` and `carrier.EvictSharedH2All()` before each combination to prevent cross-test socket reuse.
   - Use separate `http.Transport` instances (`DisableKeepAlives: true`) for download vs. upload phases.
   - Send browser `User-Agent` + `Referer: https://speed.cloudflare.com/` + `Origin: https://speed.cloudflare.com` on Cloudflare speedtest endpoints, explicitly verify `resp.StatusCode == 200`, and mirror-fallback (`speed.cloudflare.com` → `fsn1-speed.hetzner.com` → `proof.ovh.net`).

## 2. Live Server Deploy & Verification (GHCR + Railway + Cloudflare Tunnel)

1. **Discover live tunnel & Railway IDs:** Use Cloudflare MCP (`GET /accounts/{id}/cfd_tunnel`) to confirm the active healthy tunnel hostname (never assume stale `.up.railway.app` or worker URLs) and Railway MCP (`list-projects`, `describe-service`) for IDs.
2. **Wait for GHCR before redeploying:** Confirm `Publish Docker Image to GHCR` succeeded on the pushed commit SHA via `/home/nyan/.local/bin/gh run list`.
3. **Redeploy & observe `SUCCESS`:** Call `railway_mcp/redeploy` with explicit `projectId`, `environmentId`, and `serviceId`, then verify that exact deployment ID reaches `SUCCESS` with `/health` passing `[1/1]`, clean `deploy` logs, and active Cloudflare Tunnel UDP `7844` flows.
4. **Live E2E verification:** Run an in-process probe over `eth0` verifying `/health`, `/` decoy HTML, live protocol handshakes, TCP + UDP DNS, and non-destructive signed HTTP (`aether-http-sync-v1:<METHOD>:<TS>:<SHA256>:<NONCE>`) + in-tunnel `{"pull":true}` config sync.

## 3. Android In-App Update Release (`AetherUpdateManager`)

Android's `UpdateManager.kt` checks `https://api.github.com/repos/ntun7729/aether-vpn/releases/latest` (not GitHub Actions artifacts), compares semver `versionName`, and verifies SHA-256 against `SHA256SUMS.txt`.

1. Bump `versionCode` and `versionName` in `android/app/build.gradle.kts` (and fallback in `MainActivity.kt`), then commit and push to `main`.
2. Wait for `Build Android APK` to complete `success`:
   `gh run watch <run_id> --repo ntun7729/aether-vpn --exit-status`
3. Download, verify checksum, and publish the release:
   - `gh run download <run_id> --repo ntun7729/aether-vpn -n AetherVPN-Android-APK -D /tmp/rel`
   - `cd /tmp/rel/apk/release && sha256sum -c SHA256SUMS.txt`
   - `gh release create v<VER> AetherVPN-v<VER>-android-arm64.apk SHA256SUMS.txt --repo ntun7729/aether-vpn --target main --latest --title "AetherVPN v<VER> (Build <CODE>) — <Summary>"`
   - Remove `/tmp/rel` and confirm `gh api repos/ntun7729/aether-vpn/releases/latest` returns the new tag + both assets.

## 4. Shell & Tooling Notes (Windows PowerShell 5.1 → WSL2)

- WSL2 binaries: Go at `/home/nyan/.local/go/bin/go`, GitHub CLI at `/home/nyan/.local/bin/gh`.
- Do not use `&&` / `||` in PowerShell 5.1; avoid nested double quotes or unescaped `:`/`|` inside `wsl` commands (write small scratch scripts for multi-line commands).
