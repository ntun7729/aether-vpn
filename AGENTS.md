# AetherVPN — Agent Guidelines

Custom multi-path encrypted VPN (`Aether v1`: X25519 + XChaCha20-Poly1305 + PSK) with stealth multi-transport carriers, desktop proxy client, native Android `VpnService` (gVisor netstack), and Cloudflare Worker clean-IP relay.

## Repository Map

- `core/` — Shared Go library. Read root and mobile `go.mod` for required Go versions and the current CI workflow for build pins.
  - `core/proto/` — Binary frame encoding/decoding (`frame.go`).
  - `core/crypto/` — X25519 handshake, XChaCha20-Poly1305 AEAD, PSK auth, key rotation/rekeying.
  - `core/carrier/` — Stealth transports (`ws`, `h2`, `h3`, `grpc`, `sse`, `xhttp`, `media`, `pulse`), ECH (`ech.go`), TLS fragmentation (`fragment.go`), replay protection (`replay.go`), platform socket binding (`bind_linux.go`, `bind_other.go`).
  - `core/session/` — Multi-path carrier striping, stream multiplexing, failover pool (`session.go`, `pool.go`).
  - `core/spectra/`, `core/quanta/`, `core/phantom/` — protocol-specific clients, servers and stream handling. Also check PHANTOM integration under `core/session/`.
  - `core/transportpolicy/` — resolve endpoint capabilities and transport preferences. Check the actual dial path too.
  - `core/dns/`, `core/adblock/`, `core/netguard/` — DNS cache, adblock filtering, SSRF protection (`ssrf.go`).
- `tools/seekbench/` — workload runner, release plan, analyzer and Python validation tests.
- `cmd/aether-server/` — Server binary (`main.go`, `dashboard.go`) deployed via `Dockerfile` to Railway/Render/GHCR.
- `cmd/aether-client/` — Desktop SOCKS5 + HTTP proxy client.
- `mobile/` — Separate Go module (`github.com/aether-vpn/aether/mobile`) wrapping `core/` + `gvisor.dev/gvisor` TUN netstack for `gomobile` (`aether.aar`).
- `android/` — Native Kotlin/Gradle Android `VpnService` app consuming `android/app/libs/aether.aar`.
- `cf-worker/` — Plain ES-module Cloudflare Worker (`src/index.js`, `wrangler.toml`) acting as clean-IP failover front.
- `.github/workflows/` — CI for Android APK (`build-apk.yml`) and multi-arch server Docker image (`publish-ghcr.yml`).

## Critical Invariants (Do Not Break)

1. **Wire & Cross-Platform Compatibility:**
   - Trace wire changes through affected clients, server and relay boundaries. Preserve existing peers and test old/new combinations where affected. Explicit scope exclusions take priority. If compatibility requires an excluded change, leave it untouched, report the dependency and hold the incompatible change.
2. **Carrier Route Parity in `cf-worker/src/index.js`:**
   - For changed paths or HTTP methods, check route parity when in scope. Update Worker matchers only when Worker edits are authorized. Otherwise flag the integration check as outstanding.
   - Preserve streaming behavior for single-origin POSTs; only buffer `request.arrayBuffer()` when multiple failover origins exist in `ORIGIN_POOL`.
3. **Active-Probe Resistance & Healthchecks:**
   - Never break `GET /health` returning `200 OK` (required by `railway.json` and `render.yaml`).
   - Unauthenticated or non-matching HTTP requests must return normal decoy responses without leaking VPN/proxy fingerprints, stack traces, or internal headers.
4. **Security & SSRF Protection:**
   - Keep `core/netguard` SSRF checks enforced on server-side outbound dials.
   - Never weaken PSK/AEAD verification, nonce uniqueness, or replay-window checks in `core/crypto` and `core/carrier/replay.go`.
5. **`gomobile` API Constraints (`mobile/`):**
   - `mobile/` is a separate module with `replace github.com/aether-vpn/aether => ..` built via `gomobile bind -androidapi 26 -target=android/arm64`.
   - Exported functions/methods/structs in `package aethermobile` must use only `gomobile`-supported types (primitives, `string`, `[]byte`, exported structs/interfaces, `error` — no generics, maps, slices of structs, or `uint64` in exported signatures).
6. **Dockerfile Scope:**
   - `Dockerfile` only copies `go.mod`, `go.sum*`, `core/`, and `cmd/aether-server/`. Do not make `cmd/aether-server` depend on `mobile/` or `cmd/aether-client/`.
7. **Default Android-First Scope & Evidence-Only Audits:**
   - Default product scope is `core/`, `cmd/aether-server/`, `mobile/` and `android/`. Include `tools/seekbench/` for benchmark tasks. Leave desktop, `cmd/aether-client/`, Worker and infrastructure alone unless requested. Respect narrower task boundaries.
   - Label findings **Reproduced** when an observed failure or test demonstrates them, **Source-verified** when a specific input follows a traceable production path to an incorrect result, or **Unverified** when an essential condition remains unknown. For the first two, give the trigger, expected outcome, actual outcome and file/line evidence. Keep unverified hypotheses out of the bug count. Never infer live frequency or user impact from a synthetic reproduction alone.
8. **Full-Stack Config Sync & Dashboard Parity:**
   - Classify settings before editing. Keep appearance and device-only preferences local. For synchronized settings, trace ConfigStore serialization, effective equality, share/import where applicable, mobile parsing, server SyncConfig and SyncPatch, dashboard and the runtime consumer. Test absent, empty, false, older revisions and rollback. Never sync secrets or local-only preferences by accident.
9. **Keep `mobile/go.mod` Minimal:**
   - Do not commit `go get` / `go mod tidy` mutations to `mobile/go.mod`; GitHub Actions `.github/workflows/build-apk.yml` pins `gvisor` and builds `aether.aar` + signed APK cleanly.
10. **Cloudflare Tunnel Full-Duplex Streaming & 0-RTT Parity (`core/`):**
    - Every full-duplex streaming POST transport over Cloudflare Tunnel (`Spectra`, `Quanta`, `Vortex`, `PHANTOM`) must send `Content-Type: application/grpc`, `TE: trailers`, and `Cache-Control: no-store, no-transform`.
    - The server handler must flush a non-empty response frame immediately on `200 OK` (protocol preamble or zero-magic encrypted 0-byte chunk) before dialing remote targets or reading client frames, so `cloudflared` / CF Edge never buffers headers or deadlocks.
    - Pooled H3/H2 data streams must call `MarkBroken()` and close the upload pipe on `RoundTrip` failure, close late `resp.Body` if `Close()` raced ahead of `RoundTrip`, and preserve the bounded wait (currently ~12 ms, tune only with comparative evidence) on client `Read()` before empty-init opening so Android TUN `io.Copy` preserves 0-RTT TLS ClientHello piggybacking.
11. **Android TUN FakeIP UDP & Full-Cone NAT Direction (`mobile/`):**
    - FakeIP UDP flows (`adns.IsFakeIP(dstIP)`, e.g. Chrome/YouTube HTTP/3 QUIC on UDP 443) must always use dedicated 1:1 `flowID`s so replies route through `gonet.UDPConn` and gVisor restores the FakeIP source IP.
    - Unsolicited real-IP Full-Cone NAT replies must be written directly to `tunFile` (under `tunWriteMu`) outward to Android's kernel — never via `linkEP.InjectInbound(...)`.
12. **Android UI Layout Preferences (`android/`):**
    - Default UI is **Aether Horizon** (native Jetpack Compose 4-tab navigation: **Home** · **Routes** · **Activity** · **Settings**, with `NavigationRail` at `>= 600 dp` and two-pane Routes/Settings at `>= 840 dp`), with a temporary `useLegacyUi` rollback switch in Settings → Appearance until on-device parity is verified.
    - Keep the Home horizon artwork cached once via `drawWithCache` (zero continuous animation or per-frame blur), never invent missing throughput history samples, never auto-read clipboard on launch, and keep Server-Side AdBlock controls inside **Settings → DNS & ad blocking**.
    - Preserve navigation, drafts, Back and accessibility. Cover empty, offline, permission-denied, error and reconnect states. Honor reduced motion. Stop decoration and idle UI work offscreen. Show actual transport separately from configured policy. Mark missing or stale evidence explicitly.
13. **Performance Experiments, Strict Gating & Regression Discipline:**
    - Commit bug fixes and telemetry hardening separately from performance experiments.
    - Gate every performance experiment behind an independent opt-in flag disabled by default (`0`/`false`) until validated across clean and lossy profiles (`0%`, `0.5%`, `1%`, `2%` loss) and every required configuration in the current release plan. Reconcile the runner and analyzer before accepting results.
    - Apply strict per-profile promotion criteria: never promote based on aggregate averages hiding individual profile or non-target-transport regressions, and never relax existing test thresholds (e.g., `900 ms` in `v15_matrix_test.go`) to hide outliers.
14. **Proven Transport & Shaping Guardrails (`core/quanta`, `core/spectra`, `cmd/aether-server`):**
    - Any Quanta chunk-size cap must run inside `PaddingShaper.PlanChunksWithFirstCap` before `padForChunk` so split remainders and subsequent chunks retain configured padding (`FlagPad`) at their true outgoing chunk indices across `openingPhaseChunks`.
    - Do not penalize pooled H2 lanes on `!cleanEOF` at `Close()` (normal `Content-Length` downloads and completed uploads close without reading trailing `io.EOF`, causing severe upload and image-burst regressions).
    - Do not enable listener-wide `TCP_NOTSENT_LOWAT` by default on `listenServerTCP` (degrades non-H2 multi-carrier `vortex`/`helix` download goodput and fails lossy-mobile seek targets).
    - For local loopback QUIC/HTTP/3 tests, inject an ephemeral CA via `carrier.SetExtraRootCAsForTesting` rather than disabling TLS certificate verification.

## Secrets, Sensitive Files & User Preferences

- **NEVER** commit, print, log, or paste secrets from `aether.local.json`, `.env`, `AETHER_PSK`, `CF_TUNNEL_TOKEN`, `ADMIN_KEY`, or `*.keystore`/`*.jks`.
- **Railway naming & local credentials:** Never use the word `vpn` in Railway project names, service names, descriptions, or deploy messages — always use neutral names such as `edge-sync`. Read local gitignored `.env` (and `aether.local.json`) in-process for Railway/Cloudflare Tunnel/server credentials instead of re-discovering them.
- **Clickable URL delivery:** Do not rely on local `.txt` scratch file links to share URLs (the chat UI cannot preview `.txt` files). When the user explicitly asks for a live admin dashboard URL you provisioned, send the clickable `https://...` URL directly in chat.
- **Authority:** Complete requested work autonomously within scope. A review is read-only. A local fix does not authorize pushing, publishing, production deployment or credential changes. When authorized, carry out the requested operation and verify the exact target. Preserve existing credentials and rollback options. Never expose secrets in URLs or reports.
- Do not modify `cf-worker/wrangler.toml` production routes or `ORIGIN_POOL` unless explicitly requested.

### Finding bugs before fixing them

- For an open audit, start with the highest-impact user symptom or boundary. Trace one real request from producer to final consumer. Identify who owns state, how it ends and which observable outcome would prove it wrong. Check existing tests for missing cases before expanding the search.
- Choose the relevant failure paths. For concurrency, reverse completion order, cancel while blocked, duplicate cleanup and deliver an old callback after reconnect. For bounded resources, fill the queue, stop the consumer, then recover. For configuration, interrupt persistence and restart. Check related engines for the same pattern only when in scope.
- For ambiguous failures, name plausible competing causes and choose a measurement that distinguishes them. Record counterevidence. A clean race run cannot establish correct ordering. Do not count a suspicion as a defect or change behavior to satisfy an unverified theory.
- For performance, compare the same workload, negotiated transport, seed and environment. Record sample counts, errors, timeouts, latency under load and goodput. Distinguish simulated, loopback, device and production evidence. Never label a fallback run as native H3.

### Working efficiently

- Start with the current revision, local changes and relevant instructions. Reuse unchanged context. Search symbols first, then read enough surrounding code to verify behavior. Avoid repeating broad scans or generating long plans for small fixes.
- Run focused checks while iterating and the applicable final suite on the final revision. Reuse results only when inputs remain unchanged. Continue across authorized phases without routine confirmation. Never guess quota. If interrupted, record the last verified revision, uncommitted work, failures and exact next step.
- Report the result first. For each confirmed defect give severity, trigger, expected versus actual, path and lines, and regression evidence. Separate implemented, built, tested, independently reviewed, device-verified and deployed claims. Mention only relevant stages and missing evidence.

### Proving a fix

These instructions apply to reviews and implementation work; they do not authorize repository writes during a read-only audit. For bug fixes and behavior changes, use the smallest set of checks that can distinguish correct behavior from the original failure. Scale effort to risk. Skip unrelated checks for prose-only or cosmetic changes.

1. **Define one observable invariant.** Write what a user or downstream consumer must observe and the event that makes it true. Identify what would disprove the fix.
2. **Trace both ends.** For every changed boundary, follow a real value from the production writer through serialization, transport, parsing and the final decision. Record field meaning, units, identity, missing values and lifetime. Include one test using the actual producer output or a checked fixture captured from it. Mock only the external dependency needed to control the failure.
3. **Prove the test can fail.** Run the regression against the parent and the fix when practical. Otherwise use an isolated overlay or temporary copy to restore the old behavior. Check the failure is for the intended reason. Never mutate the user's working tree to perform this check. If a negative control is unavailable, say so.
4. **Challenge the result.** For async work, block real completion with a barrier, inspect state while blocked, then test success, failure, cancellation and a superseding request. For persisted settings, test restart, fallback and rollback against the final serialized state. For benchmarks, test invalid input and require the validator to refuse approval.
5. **Review separately.** When a separate reviewer is authorized and available, provide requirements, revisions, affected files and tests before the implementation summary. Otherwise do a second pass from the consumer and call it self-review.
6. **Report precisely.** Give the revision, commands, outcomes, skipped checks and any unresolved release risk. Separate implementation status, verification and release recommendation. A successful build proves compilation. Claims about on-device behavior require device evidence.

### AetherVPN examples to keep as regression tests

| Boundary | Negative control | Required observation |
|---|---|---|
| Android route identity | Serialize two nodes with the same alias and different IDs, then two URLs sharing a host. Pass the actual Go stats shape to Kotlin. | Only the verified target ID confirms the switch. A fallback preserves recovery. Unknown identity stays pending. |
| Disconnected selection | Start with A/B, select C offline, connect to C, recreate the activity, switch to D and fail. | The actual start command binds C. Rollback restores C/A in the serialized endpoint list. |
| Roaming | Block the transport resume dial below the manager, then stop or supersede it. | No readiness before authenticated completion. Late success cannot revive a stopped or replaced session. |
| Performance approval | Remove all upload startup timings from an otherwise complete release fixture. Repeat with one missing candidate row and a duplicated seed. | Incomplete evidence returns nonzero and cannot produce a promotion verdict. |

## Verification & Build Commands

Run the relevant checks before claiming any change is complete:

- **Go static checks & race tests (Android-first release scope):** Include the changed packages. Run `go vet ./core/... ./cmd/aether-server/... ./tools/seekbench` and `go test -race -count=1 ./core/... ./cmd/aether-server/... ./tools/seekbench` (use `/home/nyan/.local/go/bin/go` in local WSL2). Match any higher repetition count requested by the user.
- **Benchmark analyzer tests:** For benchmark changes run `python3 tools/seekbench/analyze_test.py` separately. Go tests do not run the Python analyzer suite.
- **Build:** Run `go build ./cmd/aether-server` for relevant server changes. Build `./cmd/aether-client` only when in scope. Direct generated binaries outside the working tree.
- **Mobile:** Root tests skip this nested module. Use a unique `mktemp -d` directory containing copies of `core/`, `mobile/`, `go.mod` and `go.sum` in their original layout. From the copied `mobile/`, apply the exact gVisor pin from the target revision’s `build-apk.yml`, then run `go mod tidy && go vet ./... && go test -race ./... && go build ./...`. Remove only the temporary directory created by this run. Never commit temporary module edits.
- **Android:** Run targeted JVM tests for changed logic when available. The owner handles manual app testing. Skip screenshots, recordings, emulator runs, device profiling and optional QA uploads unless requested. Preserve existing required CI checks.
- **GitHub:** Prefer GitHub Actions (`.github/workflows/build-apk.yml`) for full `.aar` + signed APK builds and releases, verifying the exact commit and executed steps. For authorized builds or releases, batch local commits into one push when practical. Check for an existing successful signed ARM64 build of the same revision before triggering more work. Reuse the exact verified APK and checksum. Preserve signing and required mapping files. Avoid duplicate uploads. Do not change workflows or delete existing artifacts without authorization.
- **Worker:** Only when explicitly in scope, use `node --check src/index.js` from `cf-worker/` or the requested dry run.
- **Scope discipline:** Respect the current task's scope. If an out-of-scope component depends on a change, report the dependency and keep it untouched unless authorized.
- If `go` or Android/Gradle toolchains are not installed in the current environment, state that explicitly rather than claiming tests passed.

## Code & Concurrency Conventions

- Prefer standard library and existing dependencies in `go.mod`; avoid adding heavy dependencies to `core/` (it ships in both the minimal Alpine container and Android `.aar`).
- Guard all shared connection/session/carrier state against races; avoid unbounded goroutines or unclosed channels/timers on carrier drop or failover.
- Reuse buffers (`sync.Pool`) on hot packet/frame paths (`core/proto`, `core/session`, `mobile/mobile.go`) to keep mobile memory/GC overhead low.
- Keep `cf-worker/src/index.js` dependency-free plain ES module JavaScript with neutral, non-VPN naming in public comments/responses.
