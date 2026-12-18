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

1. **Discover interfaces every session:** Run `wsl ip -4 route` before every test run — the host VPN TUN (`198.18.0.1`, lower metric) and physical gateway interface (`192.168.x.x`) can swap between `eth0` and `eth1` across restarts. Always bind `Endpoint.BindInterface` to the physical gateway interface.
2. **Build as normal user, run as root:** Compile Go probe/benchmark binaries as the regular WSL user (`/home/nyan/.local/go/bin/go build -o /tmp/<bin> ...`) so `/home/nyan/go` module cache is reused, then run with `wsl -u root /tmp/<bin>` so `Endpoint.BindInterface = "eth0"` (`SO_BINDTODEVICE`) succeeds for TCP, UDP/QUIC, and DNS.
3. **Never print secrets:** Read PSK/endpoints in-process from gitignored `aether.local.json`; never echo PSK, tokens, or admin keys to stdout or logs.
4. **Fair 1-by-1 speedtest hygiene:**
   - Call `carrier.EvictSharedH3All()` and `carrier.EvictSharedH2All()` before each combination to prevent cross-test socket reuse.
   - Use separate `http.Transport` instances (`DisableKeepAlives: true`) for download vs. upload phases.
   - Send browser `User-Agent` + `Referer: https://speed.cloudflare.com/` + `Origin: https://speed.cloudflare.com` on Cloudflare speedtest endpoints, explicitly verify `resp.StatusCode == 200`, and mirror-fallback (`speed.cloudflare.com` → `fsn1-speed.hetzner.com` → `proof.ovh.net`).

## 2. Live Server Deploy & Verification (GHCR + Railway + Cloudflare Tunnel)

1. **Neutral Railway naming & local `.env`:** **NEVER** use the word `vpn` in Railway project names, service names, descriptions, or deploy messages (always use neutral names such as `edge-sync`). Read gitignored `.env` (and `aether.local.json`) in-process to load `RAILWAY_*`, `CF_ACCOUNT_ID`, `CF_TUNNEL_ID`, `CF_TUNNEL_HOST`, `CF_TUNNEL_TOKEN`, `AETHER_PSK`, and `ADMIN_KEY` without rediscovering them — never print or echo secret values.
2. **Wait for GHCR before redeploying:** Confirm `Publish Docker Image to GHCR` succeeded on the pushed commit SHA via `/home/nyan/.local/bin/gh run list`.
3. **Redeploy & observe `SUCCESS`:** Call `railway_mcp/redeploy` with explicit `projectId`, `environmentId`, and `serviceId`, then verify that exact deployment ID reaches `SUCCESS` with `/health` passing `[1/1]`, clean `deploy` logs, and active Cloudflare Tunnel UDP `7844` flows.
4. **Live E2E verification:** Run an in-process probe over the physical interface verifying `/health`, `/` decoy HTML, live protocol handshakes, TCP + UDP DNS, and non-destructive signed HTTP (`aether-http-sync-v1:<METHOD>:<TS>:<SHA256>:<NONCE>`) + in-tunnel `{"pull":true}` config sync.
5. **Fresh Railway account provisioning (when `list-projects` is empty):**
   - Load credentials from gitignored `.env` in-process (update `RAILWAY_*` IDs in `.env` after provisioning).
   - Call `list-workspaces` → `create-project` (`name: "edge-sync"`, `defaultEnvironmentName: "production"`) → `create-service` (`name: "edge-sync"`, empty service, `staged: false`).
   - Call `set-variables` (`skipDeploys: true`, `staged: false`) with `AETHER_PSK`, `ADMIN_KEY`, `CF_TUNNEL_TOKEN`, `CF_TUNNEL_PROTOCOL=quic`, `ADBLOCK_PRESET=hagezi_light`, `ADBLOCK_SNI=true`, `TUNNEL_PATH=/ws/sync`, `PORT=8080`.
   - Call `update-service` (`staged: false`) with `healthcheckPath: "/health"`, `healthcheckTimeout: 60`, `regions: {"asia-southeast1-eqsg3a": {"numReplicas": 1}}`, `restartPolicyType: "ON_FAILURE"`, `restartPolicyMaxRetries: 10`.
   - Call `connect-service-source` (`image: "ghcr.io/ntun7729/aether-server:latest"`, `staged: false`) to trigger the initial deploy cleanly with all variables already present.
   - Confirm deployment reaches `SUCCESS`, tunnel status is `healthy`, and `https://<CF_TUNNEL_HOST>/<ADMIN_KEY>` returns `HTTP 200` (`AetherVPN · Control Plane`).

## 3. Android In-App Update Release (`AetherUpdateManager`)

Android's `UpdateManager.kt` checks `https://api.github.com/repos/ntun7729/aether-vpn/releases/latest` (not GitHub Actions artifacts), compares semver `versionName`, and verifies SHA-256 against `SHA256SUMS.txt`.

1. Bump version in **all 3 places** so server, Docker image, and Android APK stay in sync:
   - `cmd/aether-server/dashboard.go` (`const serverVersion = "<VER>"`)
   - `android/app/build.gradle.kts` (`versionCode` and `versionName`)
   - `android/app/src/main/java/com/aether/vpn/MainActivity.kt` (fallback `versionName` and `versionCode`)
   Commit and push to `main`.
2. Wait for **both** `Publish Docker Image to GHCR` and `Build Android APK` to complete `success` on the pushed SHA (`gh run watch <run_id> --exit-status`).
3. Redeploy Railway `edge-sync` once GHCR succeeds and confirm `SUCCESS`.
4. Verify the GitHub Release published automatically by `Build Android APK` (the workflow checks `apksigner` + `sha256sum -c SHA256SUMS.txt`, publishes `v<VER>` with `AetherVPN-v<VER>-android-arm64.apk` and `SHA256SUMS.txt` when tag `v<VER>` does not yet exist, and skips uploading a duplicate APK artifact):
   - `gh release view v<VER> --repo ntun7729/aether-vpn`
   - Only if a release was skipped or needs manual publication from a non-release artifact: download `AetherVPN-Android-APK`, verify `(cd /tmp/rel/apk/release && sha256sum -c SHA256SUMS.txt)`, run `gh release create`, and remove `/tmp/rel`.

## 4. Shell & Tooling Notes (Windows PowerShell 5.1 → WSL2)

- WSL2 binaries: Go at `/home/nyan/.local/go/bin/go`, GitHub CLI at `/home/nyan/.local/bin/gh`.
- Do not use `&&` / `||` in PowerShell 5.1; avoid nested double quotes or unescaped `:`/`|` inside `wsl` commands (write small scratch scripts for multi-line commands).
- **Offline `mobile/` compile check:** Check cached gVisor version via `ls /home/nyan/go/pkg/mod/gvisor.dev/`, copy `mobile/*.go` and `mobile/go.mod` to `/tmp/mobile-check`, run `go mod edit -replace=github.com/aether-vpn/aether=/home/nyan/Memory/aether-vpn -require=gvisor.dev/gvisor@<cached-ver>`, then `GOPROXY=off go mod tidy` and `GOPROXY=off go build .` (finishes in ~3s without hitting `proxy.golang.org` through host VPN). Clean up `/tmp/mobile-check` afterward.

## 5. Local Reproducible `tc netem` Benchmarking (`tools/seekbench/`)

1. **Unprivileged Linux namespace isolation:** Run each cell in `unshare -rn` with `ip link set lo up`, `ip link set dev lo mtu 1500`, and port-scoped `u32` `tc netem` filters on a **fixed non-ephemeral server port** (e.g., `19443` — never `127.0.0.1:0`, which can trigger Linux loopback ephemeral-port self-connect). Keep upstream echo/data sinks at `0 ms / 0%` loss.
2. **Matched seeds & alternating order:** Tear down and re-apply `tc qdisc` with the exact same `loss <X>% seed <N>` before every cell (`Rep 1` seed `424242`: `C0→C1→C2→C3`; `Rep 2` seed `848484`: `C3→C2→C1→C0`). Pool raw millisecond samples across reps in `tools/seekbench/analyze.py` — never average percentiles.
3. **Upload & stats hygiene:** Measure upload startup latency separately from steady-state upload throughput counted on **server-received bytes** (prevents client `AsyncPipe` burst distortion and `0.00 Mbps` artifacts), drain queues between phases, and query `GET /api/stats` with header `X-Admin-Key: <ADMIN_KEY>` to verify live `tcp_notsent_lowat` effective bytes.
4. **Parallelize rate-paced slices across background tasks:** Rate-limited (`16 Mbps`) and lossy (`0.5%–2%`) slices consume `< 15–20%` of 1 CPU core each. Build binaries once (`SKIP_BUILD=1`), keep competing cells of the same `(profile, loss, transport)` slice strictly sequential, and shard independent slices (or `TSPECS_OVERRIDE` transport groups) across parallel background tasks within CPU headroom instead of running multi-hour sequential loops.
5. **Safe process cleanup:** When stopping stray benchmark binaries with `pkill -f`, use a bracketed character class (e.g., `pkill -f "/tmp/aether-seekbench-r12/[b]in/"`) so `pkill` does not match and kill its own subshell.
