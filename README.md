# AetherVPN — Custom Multi-Path Encrypted VPN

Custom binary VPN protocol (`Aether v1`), exit server + live control-plane dashboard, native Windows Desktop GUI + Wintun TUN app, cross-platform CLI proxy client, Cloudflare Worker edge relay, and native Android `VpnService` app designed to outperform Xray on **Railway**, **Render**, and **Cloudflare Workers**.

## Key Capabilities

- **Post-Quantum Hybrid End-to-End Encryption (X25519 + ML-KEM-768 + AEAD + PSK):** Even when routed through Cloudflare Workers or PaaS edge proxies, relays only see opaque encrypted binary frames with anti-DPI padding and live zero-drop AEAD rekeying.
- **14 Pluggable Stealth Transports + Multi-Path Striping:** Happy-Eyeballs Auto racer across WebSocket, Media Video/Call, Range 206 CDN, HTTP/3 QUIC, QUIC Multi 0-RTT, XHTTP, gRPC, HTTP/2, RPC, WS-H2, Asset, Pulse, DoH, and Hybrid 4-in-1 — with bidirectional single-stream carrier striping (`pinned` / `smart` / `striped`).
- **Zero-Drop Carrier Recovery & Automatic Failover:** Reliable sequence numbers + replay buffer recover dropped carriers without killing active streams, with automatic primary/fallback failover and recovery.
- **Native L3 TUN on Android (`VpnService` + `gVisor`) & Windows (`Wintun` + `gVisor`):** Full TCP, UDP, FakeIP instant DNS, and SNI/DNS AdBlock with zero third-party proxy apps needed.
- **Active-Probe Resistant & Silent by Default:** Unauthenticated HTTP requests receive a stealth decoy page (or optional live reverse-proxy decoy), `/health` returns `200 OK`, and the admin control plane lives behind `/{ADMIN_KEY}/` with live bidirectional Server ↔ Client config sync.

---

## 1. Deploy the Server (Any Docker Platform — Railway / Render / Koyeb / Fly / VPS)

Prebuilt multi-arch Docker image (`linux/amd64`, `linux/arm64`) on GitHub Container Registry:

```text
ghcr.io/ntun7729/aether-server:latest
```

Run on any Docker host:
```bash
docker run -d --name aether-server -p 8080:8080 \
  -e AETHER_PSK="your-secret-key" \
  -e ADMIN_KEY="your-admin-dashboard-key" \
  -e TUNNEL_PATH="/ws/sync" \
  ghcr.io/ntun7729/aether-server:latest
```

### Option A: Railway (Primary)
1. Push this repo to GitHub (or deploy `ghcr.io/ntun7729/aether-server:latest` directly).
2. In **Railway**, click **New Project → Deploy from GitHub Repo** and select `aether-vpn`.
3. Railway automatically detects `Dockerfile` and `railway.json` (healthcheck `/health`).
4. Add environment variables:
   - `AETHER_PSK` = `<your-long-random-secret>` (generate with `openssl rand -hex 32`)
   - `ADMIN_KEY` = `<your-dashboard-secret>` (generate with `openssl rand -hex 32`; dashboard lives at `https://<domain>/<ADMIN_KEY>/`)
   - `TUNNEL_PATH` = `/ws/sync` (optional, default `/ws/sync`)
   - `UPSTREAM_DNS` = `94.140.14.14:53,94.140.15.15:53` (optional, AdGuard DNS default)
5. Generate a public domain in Railway Networking → your primary URL is:
   `wss://<your-railway-domain>/ws/sync`

### Option B: Render (Fallback)
1. In **Render**, click **New → Blueprint** and connect the same GitHub repo.
2. Render reads `render.yaml`, builds `Dockerfile`, and auto-generates `AETHER_PSK` and `ADMIN_KEY` (set `AETHER_PSK` to match Railway for seamless failover).
3. Your fallback URL is:
   `wss://<your-render-domain>.onrender.com/ws/sync`

### Option C: Cloudflare Worker Clean-IP Front (`cf-worker/`)
If your ISP throttles Railway/Render domains, deploy `cf-worker/` to Cloudflare Workers:
1. Edit `cf-worker/wrangler.toml` and set `ORIGIN_POOL` to your comma-separated Railway/Render origin URLs (e.g. `https://<railway-domain>`).
2. Deploy with `cd cf-worker && npx wrangler deploy`.
3. Import your Worker URL (and optional Cloudflare Clean IP) in the Android app, Windows Desktop app, or CLI client.

---

## 2. Android App & Windows Desktop App

- **Android APK (`android/`):** Built automatically via GitHub Actions (**Build Android APK**) and attached to GitHub Releases (`app-release.apk`). Supports 1-tap `aether://` import (including deep links), per-node Clean IP/SNI/Host overrides, Cloudflare CIDR Clean IP scanner, protocol benchmarks, and bidirectional Server Sync.
- **Windows Desktop (`desktop/`):** Native Windows System Tray GUI + Full Wintun L3 TUN & Local SOCKS5/HTTP Proxy (`AetherVPN.exe`), attached to GitHub Releases. Supports 1-tap `aether://` import, Full TUN with FakeIP DNS, live server sync, and built-in speedtest/benchmark tools.

---

## 3. Run the CLI Proxy Client (Linux / macOS / Windows)

Connect directly with a 1-tap `aether://` link exported from the dashboard:
```bash
./aether-client -uri "aether://<your-share-uri>" -listen 127.0.0.1:1080
```

Or pass flags manually:
```bash
./aether-client \
  -server wss://<your-railway-domain>/ws/sync \
  -fallback wss://<your-worker-domain>/ws/sync \
  -psk "<your-AETHER_PSK>" \
  -carriers 4 \
  -listen 127.0.0.1:1080
```

Then point any browser or tool to `socks5h://127.0.0.1:1080` or `http://127.0.0.1:1080`.
