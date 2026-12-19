---
name: aether-ops
description: >-
  Use when running live server E2E or speedtests behind a WSL2 host VPN TUN,
  deploying or provisioning Railway and Cloudflare Tunnel, cutting or verifying
  Android GitHub Releases, running offline mobile Go checks or PowerShell-to-WSL2
  commands, or running tc-netem benchmarks in tools/seekbench.
---

# AetherVPN Operational Runbook

Read-only probes, local builds, and benchmark runs never authorize pushing, GitHub Releases, or Railway deployments. Check scope before executing §§2–3.

| Task | Section |
|---|---|
| Live server E2E / 1-by-1 speedtest bypassing WSL2 host VPN TUN | §1 |
| Authorized Railway + Cloudflare Tunnel deploy or fresh provisioning | §2 |
| Android-only or Android + server GitHub Release (`AetherUpdateManager`) | §3 |
| Native WSL2 vs. PowerShell 5.1 shell notes & offline `mobile/` verification | §4 |
| Reproducible `tc netem` loopback benchmarking (`tools/seekbench/`) | §5 |

## 1. Live Testing & Speedtests (Bypassing Host VPN TUN in WSL2)

1. **Discover the physical interface every session:** Run `ip -4 route` (plus `ip rule` / `ip route show table all` if mirrored networking is active; prefix `wsl` only when calling from Windows PowerShell 5.1). Identify the default gateway interface that is **not** the host VPN TUN (e.g., not `198.18.0.1` / `tun*` — interfaces like `eth0` and `eth1` can swap across restarts). Never hardcode `eth0`; bind `Endpoint.BindInterface` to the discovered `<phys_iface>` and confirm one probe bypasses the TUN.
2. **Build as normal user, run elevated from a unique temp dir:** Compile Go probe/benchmark binaries into `TMP="$(mktemp -d)"` (with `trap 'rm -rf "$TMP"' EXIT`) as the regular user so the Go module cache is reused, then run elevated (`sudo` / root in Linux, or `wsl -u root` from Windows) so `SO_BINDTODEVICE` succeeds for TCP, UDP/QUIC, and DNS. If `/etc/resolv.conf` points to a local or VPN fake-IP stub (e.g., `198.18.x.x`), target an external DNS server directly over `<phys_iface>`.
3. **Never print secrets:** Read PSK and endpoints in-process from gitignored `aether.local.json`; never echo PSK, tokens, or admin keys to stdout, logs, or CLI flags.
4. **Fair 1-by-1 speedtest hygiene:**
   - Call `carrier.EvictSharedH3All()` and `carrier.EvictSharedH2All()` before each combination to prevent cross-test socket reuse.
   - Use separate `http.Transport` instances (`DisableKeepAlives: true`) for download vs. upload phases.
   - Send browser `User-Agent`, `Referer: https://speed.cloudflare.com/`, and `Origin: https://speed.cloudflare.com` on Cloudflare speedtest endpoints, verify `resp.StatusCode == 200`, and mirror-fallback (`speed.cloudflare.com` → `fsn1-speed.hetzner.com` → `proof.ovh.net`).

## 2. Live Server Deploy & Verification (GHCR + Railway + Cloudflare Tunnel)

**Scope gate:** Execute this section only when server deployment, Railway redeploy, or fresh Railway provisioning is explicitly authorized.

1. **Neutral Railway naming & local `.env`:** **NEVER** use the word `vpn` in Railway project names, service names, descriptions, or deploy messages (use neutral names such as `edge-sync`). Read gitignored `.env` and `aether.local.json` in-process for `RAILWAY_*`, `CF_ACCOUNT_ID`, `CF_TUNNEL_ID`, `CF_TUNNEL_HOST`, `CF_TUNNEL_TOKEN`, `AETHER_PSK`, and `ADMIN_KEY` — never print or echo secret values.
2. **Wait for GHCR before redeploying:** Confirm `Publish Docker Image to GHCR` succeeded on the exact pushed commit SHA via `gh run list --commit <SHA>` (use `/home/nyan/.local/bin/gh` if `gh` is not on `PATH`).
3. **Redeploy & verify `SUCCESS`:** Call `railway_mcp/redeploy` with explicit `projectId`, `environmentId`, and `serviceId`, then verify that exact deployment ID reaches `SUCCESS` with `/health` passing `[1/1]`, clean deploy logs, and active Cloudflare Tunnel UDP `7844` flows.
4. **Live E2E verification:** Run an in-process probe over `<phys_iface>` verifying `/health`, `/` decoy HTML, live protocol handshakes, TCP + UDP DNS, and non-destructive signed HTTP sync (`aether-http-sync-v1:<METHOD>:<TS>:<SHA256>[:<NONCE>]` HMAC-SHA256 with PSK) + in-tunnel `{"pull":true}` config sync.
5. **Fresh Railway account provisioning (only when `list-projects` is empty):**
   - Load credentials from gitignored `.env` in-process (update `RAILWAY_*` IDs in `.env` after provisioning).
   - Call `list-workspaces` → `create-project` (`name: "edge-sync"`, `defaultEnvironmentName: "production"`) → `create-service` (`name: "edge-sync"`, empty service, `staged: false`).
   - Call `set-variables` (`skipDeploys: true`, `staged: false`) with `AETHER_PSK`, `ADMIN_KEY`, `CF_TUNNEL_TOKEN`, `CF_TUNNEL_PROTOCOL=quic`, `ADBLOCK_PRESET=hagezi_light`, `ADBLOCK_SNI=true`, `TUNNEL_PATH=/ws/sync`, `PORT=8080`.
   - Call `update-service` (`staged: false`) with `healthcheckPath: "/health"`, `healthcheckTimeout: 60`, `regions: {"asia-southeast1-eqsg3a": {"numReplicas": 1}}`, `restartPolicyType: "ON_FAILURE"`, `restartPolicyMaxRetries: 10`.
   - Call `connect-service-source` (`image: "ghcr.io/ntun7729/aether-server:latest"`, `staged: false`) to trigger the initial deploy cleanly with all variables already present.
   - Confirm deployment reaches `SUCCESS`, tunnel status is `healthy`, and an in-process probe of `https://<CF_TUNNEL_HOST>/<ADMIN_KEY>` (never passing `<ADMIN_KEY>` in CLI args or logs) returns `HTTP 200` (`AetherVPN · Control Plane`).

## 3. Android Release & In-App Updater (`AetherUpdateManager` / `UpdateManager.kt`)

Android's `UpdateManager.kt` (`AetherUpdateManager`) checks `https://api.github.com/repos/ntun7729/aether-vpn/releases/latest`, compares semver `versionName`, and verifies SHA-256 against `SHA256SUMS.txt`.

1. **Pre-flight checks:** Before bumping or pushing, check existing git tags, GitHub Releases (`gh release list --repo ntun7729/aether-vpn`), current `versionCode`, branch protections, and `.github/workflows/build-apk.yml` triggers. Preserve `applicationId = "com.aether.vpn"` and the persistent release signing identity (`apksigner` SHA-256 checked in CI). Run local Android JVM tests (`gradle -p android testDebugUnitTest`) when available.
2. **Bump only the versions matching the authorized release scope:**
   - **Android-only release (no server changes):** Bump `versionCode` and `versionName` in `android/app/build.gradle.kts` and update the fallback in `android/app/src/main/java/com/aether/vpn/MainActivity.kt` (`appVersionInfo`). Leave `cmd/aether-server/dashboard.go` untouched (pure `android/`/`mobile/` changes will not trigger `Publish Docker Image to GHCR`; shared `core/**`/`go.mod`/`go.sum` changes still trigger GHCR automatically) and do **not** redeploy Railway. Commit, push once to `main`, and watch `Build Android APK` (`gh run watch <run_id> --exit-status`).
   - **Android + server release (only when server changed and Railway deploy is explicitly authorized):** Also bump `const serverVersion = "<VER>"` in `cmd/aether-server/dashboard.go`, push once to `main`, wait for **both** `Publish Docker Image to GHCR` and `Build Android APK` on the pushed SHA, then follow §2 for Railway.
3. **Verify published GitHub Release:** Inspect `Build Android APK` logs (confirming `apksigner` and `sha256sum -c` succeeded), check `gh release view v<VER> --repo ntun7729/aether-vpn` so tag `v<VER>` targets the exact pushed commit SHA, and verify the published `AetherVPN-v<VER>-android-arm64.apk` and `SHA256SUMS.txt` download cleanly and match SHA-256.
4. **Skipped publication guardrail:** `Build Android APK` checks `gh release view "v<VER>"`: an existing GitHub Release causes a green run to skip publication (a dangling bare git tag without a Release will not skip). Never overwrite an existing release or delete workflow artifacts to retry. Only if release `v<VER>` genuinely does not exist and must be published from a verified non-release `AetherVPN-Android-APK` artifact: download into `TMP="$(mktemp -d)"`, verify `(cd "$TMP" && sha256sum -c SHA256SUMS.txt)`, run `gh release create "v<VER>" --target "<SHA>" ...`, and remove `"$TMP"`.

## 4. Shell, WSL2 & Offline `mobile/` Verification

- **Shell context:** Inside native Linux/WSL2 bash, invoke `go` and `gh` directly (fallback paths if not on `PATH`: `/home/nyan/.local/go/bin/go`, `/home/nyan/.local/bin/gh`). Only when driving WSL2 from **Windows PowerShell 5.1**, wrap commands via `wsl`, avoid `&&`/`||`, and use small scratch scripts instead of nested quotes or unescaped `:`/`|`.
- **Offline `mobile/` verification (safe for parallel runs & git worktrees; never mutates repo `mobile/go.mod`):** Preserves relative layout so `replace github.com/aether-vpn/aether => ..` targets the current checkout and uses the exact gVisor pin from `.github/workflows/build-apk.yml` (cached under `$(go env GOMODCACHE)/gvisor.dev/`):

```sh
(
  TMP="$(mktemp -d)" && trap 'rm -rf "$TMP"' EXIT
  cp go.mod go.sum "$TMP/" && cp -r core mobile "$TMP/"
  PIN="$(grep -oE 'gvisor\.dev/gvisor@[^[:space:]]+' .github/workflows/build-apk.yml | head -n1)"
  cd "$TMP/mobile" \
    && GOPROXY=off GOSUMDB=off go get "$PIN" \
    && GOPROXY=off GOSUMDB=off go mod tidy \
    && GOPROXY=off GOSUMDB=off go vet ./... \
    && GOPROXY=off GOSUMDB=off go test -race -count=1 ./... \
    && GOPROXY=off GOSUMDB=off go build ./...
)
```

  If the pinned gVisor version is not cached locally, drop `GOPROXY=off GOSUMDB=off` when online or report the offline blocker explicitly.

## 5. Local Reproducible `tc netem` Benchmarking (`tools/seekbench/`)

1. **Loopback namespace isolation (distinct from §1):** `unshare -rn` creates an isolated loopback-only (`lo`) namespace with no physical NIC. On a fresh WSL2 kernel/AppArmor setup, preflight `unshare -rn ip link show lo` and `tc` support before running a matrix.
2. **Entrypoints:** Use `tools/seekbench/run_matrix.sh` (`matrix4 | transports8 | smoke | h3smoke`; supports `OUT_DIR`, `SKIP_BUILD=1`, `TSPECS_OVERRIDE`), `tools/seekbench/reproduce_spectra_auto.py` (cached parallel Spectra Auto A/B reproducer), and `tools/seekbench/analyze.py` (pools raw ms samples across reps — never averages percentiles). Verify analyzer changes with `python3 tools/seekbench/analyze_test.py`.
3. **Port & seed discipline:** Configure `lo` (`mtu 1500`) with port-scoped `u32` `tc netem` filters on fixed non-ephemeral ports (e.g., `19443` TCP / `19444` UDP — never `127.0.0.1:0`). Keep upstream sinks at `0 ms / 0%` loss. Re-apply `tc qdisc` with identical `loss <X>% seed <N>` before every cell (`Rep 1` seed `424242` forward; `Rep 2` seed `848484` reverse).
4. **Upload & stats hygiene:** Measure upload startup latency separately from steady-state upload throughput counted on server-received bytes, drain queues between phases, and query local `GET /api/stats` for effective `tcp_notsent_lowat` bytes by passing `X-Admin-Key` in-process or via curl config on stdin — never raw secrets in CLI arguments visible in `ps`.
5. **Parallel sharding & safe cleanup:** Build binaries once (`SKIP_BUILD=1`), keep competing cells of the same `(profile, loss, transport)` slice sequential, and give each parallel shard its own `OUT_DIR` (`mktemp -d`) while passing `SRV_BIN` and `BENCH_BIN` pointing at the prebuilt binaries (`run_matrix.sh` otherwise looks for them under `$OUT_DIR`). Clean up only PIDs or the unique temp directory created by your run (if using `pkill -f`, scope to your unique run path with a bracketed character class, e.g., `pkill -f "$RUN_DIR/[b]in/"`).
